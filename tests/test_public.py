"""Public contract tests for SSRF address checks."""

from __future__ import annotations

import pytest

from ssrfguard import check_ip, follow_redirects, parse_url, resolve_and_check


def policy(**overrides):
    base = {"schemes": ["https"], "hosts": ["allowed.example"]}
    base.update(overrides)
    return base


def test_scheme_is_matched_case_insensitively() -> None:
    assert parse_url("HTTPS://allowed.example/x")["scheme"] == "https"


def test_userinfo_is_not_part_of_the_host() -> None:
    assert parse_url("https://user:pw@allowed.example/x")["host"] == "allowed.example"


def test_resolved_private_address_is_rejected() -> None:
    with pytest.raises(ValueError):
        resolve_and_check("https://allowed.example/x", lambda host: ["127.0.0.1"], policy())


def test_carrier_grade_nat_is_not_public() -> None:
    assert check_ip("100.64.1.1") is False
    assert check_ip("8.8.8.8") is True


def test_every_redirect_hop_is_rechecked() -> None:
    def resolver(host):
        return ["10.0.0.5"] if host == "internal.example" else ["8.8.8.8"]

    chain = ["https://allowed.example/a", "https://internal.example/b"]
    with pytest.raises(ValueError):
        follow_redirects(
            chain,
            policy(hosts=["allowed.example", "internal.example"], resolver=resolver),
        )