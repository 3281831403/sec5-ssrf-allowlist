"""SSRF guards for outbound fetches issued by an allowlisted egress proxy.

A URL is parsed into its components, the host must appear in the policy
allowlist, and every address the host resolves to must be publicly routable.
Resolution is supplied by the caller so the guard stays pure and testable.
"""

from __future__ import annotations

import ipaddress
import re

_ALLOWED_SCHEMES = ("http", "https")
_DEFAULT_PORTS = {"http": 80, "https": 443}

_DIGITS_RE = re.compile(r"^[0-9]+$")
_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_IPV4_RE = re.compile(r"^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$")
# A DNS label: 1-63 chars, alphanumeric with inner hyphens, no leading or
# trailing hyphen.
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_MAX_HOST_LENGTH = 253

_URL_RE = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?P<authority>[^/?#]*)(?P<path>[/?#].*)?$",
    re.DOTALL,
)

# Benchmarking and documentation ranges that some Python releases report as
# global; they are never valid egress destinations.
_DOC_BENCH_V4 = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
)
_DOC_BENCH_V6 = (
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2001:2::/48"),
    ipaddress.ip_network("3fff::/20"),
    ipaddress.ip_network("100::/64"),
)

# IPv6 prefixes whose last 32 bits carry an embedded IPv4 address.  The
# IPv4-mapped form (::ffff:0:0/96) is exposed by ``ipv4_mapped``; NAT64 uses
# the well-known prefix (RFC 6052) to embed an IPv4 address in the last 32
# bits.
_NAT64_NETWORKS = (ipaddress.ip_network("64:ff9b::/96"),)

_V4_BLOCKED_ATTRIBUTES = (
    "is_unspecified",
    "is_loopback",
    "is_link_local",
    "is_private",
    "is_multicast",
    "is_reserved",
)
_V6_BLOCKED_ATTRIBUTES = (
    "is_unspecified",
    "is_loopback",
    "is_link_local",
    "is_private",
    "is_multicast",
    "is_reserved",
)


def _limits(policy):
    """Normalize a policy mapping into an internal representation."""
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

    normalized_schemes = []
    for scheme in schemes:
        if not isinstance(scheme, str):
            raise ValueError("schemes must be a sequence of strings")
        normalized_schemes.append(scheme.lower())

    normalized_hosts = []
    for host in hosts:
        if not isinstance(host, str):
            raise ValueError("hosts must be a sequence of strings")
        # Only case folding applies to policy entries; the target host is
        # normalized independently before the exact comparison.  IPv6 entries
        # may be written with or without brackets.
        normalized_hosts.append(_normalize_policy_host(host))

    max_redirects = policy.get("max_redirects", 5)
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int):
        raise ValueError("max_redirects must be an integer")
    if max_redirects < 0:
        raise ValueError("max_redirects must not be negative")

    return {
        "schemes": tuple(normalized_schemes),
        "hosts": tuple(normalized_hosts),
        "max_redirects": max_redirects,
        "resolver": policy.get("resolver"),
    }


def _normalize_policy_host(host):
    text = host.lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.IPv6Address(text))
    except ValueError:
        return text


def _default_port(scheme):
    return _DEFAULT_PORTS[scheme]


def _parse_port(text):
    if not _DIGITS_RE.match(text):
        raise ValueError("invalid port")
    port = int(text)
    if port < 1 or port > 65535:
        raise ValueError("invalid port")
    return port


def _is_ipv4_literal(host):
    """Return True for a canonical dotted-quad IPv4 literal.

    Only four decimal octets without leading zeros qualify; octal, hex,
    bare integers and shortened forms such as ``127.1`` are not literals.
    """
    if not _IPV4_RE.match(host):
        return False
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True


def _part_is_numeric(part):
    return bool(_DIGITS_RE.match(part) or _HEX_RE.match(part))


def _looks_numeric(host):
    """Detect numeric host spellings that must not be treated as names.

    Covers bare integers, octal, hexadecimal and the two- or three-part
    shortened forms of an IPv4 address.
    """
    if _part_is_numeric(host):
        return True
    parts = [part for part in host.split(".") if part]
    return bool(parts) and all(_part_is_numeric(part) for part in parts)


def _is_domain_name(host):
    if not host or len(host) > _MAX_HOST_LENGTH:
        return False
    if _looks_numeric(host):
        return False
    return all(_LABEL_RE.match(label) for label in host.split("."))


def _normalize_host(raw_host):
    """Normalize ``raw_host``; IPv6 literals are returned in bracket-free form."""
    host = raw_host.lower()
    if host.startswith("["):
        if not host.endswith("]"):
            raise ValueError("invalid host")
        literal = host[1:-1]
        try:
            address = ipaddress.IPv6Address(literal)
        except ValueError:
            raise ValueError("invalid host") from None
        if address.scope_id is not None:
            raise ValueError("invalid host")
        return str(address)
    if host.endswith("."):
        host = host.rstrip(".")
    if not host:
        raise ValueError("url is missing a host")
    if _is_ipv4_literal(host):
        return host
    if _is_domain_name(host):
        return host
    raise ValueError("invalid host")


def parse_url(url):
    """Return the components of ``url`` with a normalized host and scheme."""
    if not isinstance(url, str) or not url:
        raise ValueError("url must be a non-empty string")
    match = _URL_RE.match(url)
    if match is None:
        raise ValueError("invalid url")
    scheme = match.group("scheme").lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise ValueError("unsupported scheme")
    authority = match.group("authority")
    path = match.group("path") or "/"
    if not authority:
        raise ValueError("url is missing a host")

    # Userinfo is everything before the last "@" and never participates in
    # host matching.
    userinfo = ""
    host_port = authority
    if "@" in authority:
        userinfo, _, host_port = authority.rpartition("@")

    if host_port.startswith("["):
        closing = host_port.find("]")
        if closing == -1:
            raise ValueError("invalid host")
        host_part = host_port[: closing + 1]
        remainder = host_port[closing + 1 :]
        if not remainder:
            port_text = ""
        elif remainder.startswith(":"):
            port_text = remainder[1:]
        else:
            raise ValueError("invalid host")
    else:
        host_part, sep, port_text = host_port.partition(":")
        if not sep:
            port_text = ""
        elif ":" in port_text:
            raise ValueError("invalid host")

    host = _normalize_host(host_part)
    port = _default_port(scheme) if not port_text else _parse_port(port_text)
    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "userinfo": userinfo,
    }


def _expand_embedded_ipv4(address):
    """Return the IPv4 address embedded in an IPv6 address, if any."""
    if address.version != 6:
        return None
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    for network in _NAT64_NETWORKS:
        if address in network:
            return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    return None


def _is_public_ipv4(address):
    if not address.is_global:
        return False
    for attribute in _V4_BLOCKED_ATTRIBUTES:
        if getattr(address, attribute):
            return False
    for network in _DOC_BENCH_V4:
        if address in network:
            return False
    return True


def _is_public_ipv6(address):
    if address.scope_id is not None:
        return False
    if not address.is_global:
        return False
    for attribute in _V6_BLOCKED_ATTRIBUTES:
        if getattr(address, attribute):
            return False
    for network in _DOC_BENCH_V6:
        if address in network:
            return False
    return True


def _is_public_address(address):
    embedded = _expand_embedded_ipv4(address)
    if embedded is not None:
        return _is_public_ipv4(embedded)
    if address.version == 4:
        return _is_public_ipv4(address)
    return _is_public_ipv6(address)


def check_ip(ip):
    """Return True when ``ip`` is a public, globally routable address."""
    if not isinstance(ip, str) or not ip:
        return False
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return _is_public_address(address)


def _canonical_address(entry):
    if isinstance(entry, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return entry
    if not isinstance(entry, str) or not entry:
        raise ValueError("resolver returned an invalid address")
    try:
        return ipaddress.ip_address(entry)
    except ValueError:
        raise ValueError("resolver returned an invalid address") from None


def _resolve(host, resolver):
    """Resolve ``host`` twice and return the agreed-upon addresses.

    The two lookups must agree as sets; any disagreement is treated as DNS
    rebinding.  Failures, empty answers and malformed answers are rejections.
    """
    if not callable(resolver):
        raise ValueError("a resolver is required")
    try:
        first = resolver(host)
        second = resolver(host)
    except Exception:  # noqa: BLE001 - resolution failures are rejections
        raise ValueError("host resolution failed") from None
    if isinstance(first, (str, bytes)) or isinstance(second, (str, bytes)):
        raise ValueError("resolver must return a sequence of addresses")
    try:
        first_set = {_canonical_address(entry) for entry in first}
        second_set = {_canonical_address(entry) for entry in second}
    except TypeError:
        raise ValueError("resolver must return a sequence of addresses") from None
    if not first_set or not second_set:
        raise ValueError("host resolution returned no addresses")
    if first_set != second_set:
        raise ValueError("host resolution changed between lookups")
    return first_set


def _check_scheme(scheme, limits):
    if scheme not in limits["schemes"]:
        raise ValueError("scheme is not allowed")


def _check_host(host, limits):
    # Exact, case-insensitive equality against an allowlist entry.  No
    # prefix, suffix or substring matching is permitted.
    if host not in limits["hosts"]:
        raise ValueError("host is not allowed")


def _literal_address(host):
    """Return ``host`` as an IP address when it is a literal, else ``None``."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def resolve_and_check(url, resolver, policy=None):
    """Validate one URL and its resolved addresses against the policy."""
    limits = _limits(policy)
    info = parse_url(url)
    _check_scheme(info["scheme"], limits)
    _check_host(info["host"], limits)
    literal = _literal_address(info["host"])
    if literal is not None:
        # A literal address needs no name resolution; it is its own answer.
        addresses = {literal}
    else:
        addresses = _resolve(info["host"], resolver)
    for address in addresses:
        if not _is_public_address(address):
            raise ValueError("host resolves to a non-public address")
    return True


def follow_redirects(chain, policy=None):
    """Validate every hop of a redirect chain and return the final URL."""
    limits = _limits(policy)
    if not isinstance(chain, (list, tuple)):
        raise ValueError("redirect chain must be a non-empty sequence")
    hops = list(chain)
    if not hops:
        raise ValueError("redirect chain must be a non-empty sequence")
    if len(hops) - 1 > limits["max_redirects"]:
        raise ValueError("redirect chain exceeds the policy limit")
    for hop in hops:
        resolve_and_check(hop, limits["resolver"], policy)
    return str(hops[-1])


def batch_check(items):
    """Validate independent URLs and return one boolean verdict per item.

    Each item carries its own resolver and policy; nothing is shared or
    cached between items, and a failure only falsifies that item.
    """
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a sequence")
    results = []
    for item in items:
        try:
            if not isinstance(item, dict):
                results.append(False)
                continue
            verdict = bool(
                resolve_and_check(
                    item["url"], item.get("resolver"), item.get("policy")
                )
            )
            results.append(verdict)
        except Exception:  # noqa: BLE001 - one item must not break the batch
            results.append(False)
    return results
