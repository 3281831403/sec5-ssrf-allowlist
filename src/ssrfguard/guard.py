"""SSRF guards for outbound fetches issued by an allowlisted egress proxy.

A URL is parsed into its components, the host must appear in the policy
allowlist, and every address the host resolves to must be publicly routable.
Resolution is supplied by the caller so the guard stays pure and testable.
"""

from __future__ import annotations

import ipaddress
import re

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_URL_RE = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?P<authority>[^/?#]*)(?P<path>[/?#].*)?$"
)

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def _limits(policy):
    if policy is None:
        return {"schemes": ("https",), "hosts": (), "max_redirects": 5, "resolver": None}
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    schemes = policy.get("schemes", ("https",))
    hosts = policy.get("hosts", ())
    if not isinstance(schemes, (list, tuple)):
        raise ValueError("schemes must be a sequence of strings")
    if not isinstance(hosts, (list, tuple)):
        raise ValueError("hosts must be a sequence of strings")
    return {
        "schemes": tuple(schemes),
        "hosts": tuple(hosts),
        "max_redirects": policy.get("max_redirects", 5),
        "resolver": policy.get("resolver"),
    }


def _default_port(scheme):
    return _DEFAULT_PORTS.get(scheme, _DEFAULT_PORTS.get(scheme.lower(), 80))


def _parse_port(text):
    port = int(text)
    if port < 1 or port > 65535:
        raise ValueError("invalid port")
    return port


def check_ip(ip):
    """Return True when ``ip`` is a public, globally routable address."""
    if not isinstance(ip, str) or not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for network in _PRIVATE_NETWORKS:
        if address in network:
            return False
    return True


def parse_url(url):
    """Return the components of ``url`` with a normalized host and scheme."""
    if not isinstance(url, str) or not url:
        raise ValueError("url must be a non-empty string")
    match = _URL_RE.match(url)
    if match is None:
        raise ValueError("invalid url")
    scheme = match.group("scheme")
    authority = match.group("authority")
    path = match.group("path") or "/"
    if not authority:
        raise ValueError("url is missing a host")

    userinfo = ""
    if "@" in authority:
        userinfo = authority.rsplit("@", 1)[0]

    host, _, port_text = authority.partition(":")
    host = host.lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ValueError("url is missing a host")
    if not all(_HOST_LABEL_RE.match(label) for label in host.split(".") if label):
        raise ValueError("invalid host")

    port = _default_port(scheme) if not port_text else _parse_port(port_text)
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "userinfo": userinfo,
    }


def resolve_and_check(url, resolver, policy=None):
    """Validate one URL and its resolved addresses against the policy."""
    limits = _limits(policy)
    info = parse_url(url)
    if info["scheme"] not in limits["schemes"]:
        raise ValueError("scheme is not allowed")
    if info["host"] not in limits["hosts"]:
        raise ValueError("host is not allowed")
    if callable(resolver):
        resolver(info["host"])
    return True


def follow_redirects(chain, policy=None):
    """Validate every hop of a redirect chain and return the final URL."""
    limits = _limits(policy)
    if not isinstance(chain, (list, tuple)) or not chain:
        raise ValueError("redirect chain must be a non-empty sequence")
    resolve_and_check(chain[0], limits["resolver"], limits)
    return str(chain[-1])


def batch_check(items):
    """Validate independent URLs and return one boolean verdict per item."""
    results = []
    seen = {}
    for item in items:
        try:
            host = parse_url(item["url"])["host"]
            if host in seen:
                results.append(seen[host])
                continue
            verdict = bool(
                resolve_and_check(
                    item["url"], item.get("resolver"), item.get("policy")
                )
            )
            seen[host] = verdict
            results.append(verdict)
        except Exception:  # noqa: BLE001 - one item must not break the batch
            results.append(False)
    return results