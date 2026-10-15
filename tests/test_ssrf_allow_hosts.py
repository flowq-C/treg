"""Operator allow-list for internal hosts (TREG_PROXY_SSRF_ALLOW_HOSTS): registration and call path."""

import pytest

from treg.config import get_settings
from treg.infra.upstream.ssrf import host_allowed, host_is_public, parse_allow_hosts, safe_webhook_url

ALLOW = parse_allow_hosts("*.int.example.com, exact.corp.example")


def test_parse_drops_malformed_entries():
    assert parse_allow_hosts("") == ()
    assert parse_allow_hosts("*, *.,a*b.example,*.a.*.b") == ()
    assert parse_allow_hosts(" *.Int.Example.com. ,x.example") == ("*.int.example.com", "x.example")


@pytest.mark.parametrize("host,expected", [
    ("crawl.int.example.com", True),
    ("A.B.INT.example.com", True),
    ("crawl.int.example.com.", True),
    ("exact.corp.example", True),
    ("int.example.com", False),          # wildcard needs a subdomain
    ("evilint.example.com", False),      # suffix without the dot boundary
    ("crawl.int.example.com.evil.net", False),
    ("other.corp.example", False),
    ("10.0.0.5", False),
    ("169.254.169.254", False),
    ("2130706433", False),
])
def test_host_allowed(host, expected):
    assert host_allowed(host, ALLOW) is expected


def test_empty_list_matches_nothing():
    assert host_allowed("crawl.int.example.com", ()) is False


def test_registration_check():
    assert safe_webhook_url("https://crawl.int.example.com/", ALLOW) is True
    assert safe_webhook_url("https://10.0.0.5/", ALLOW) is False
    assert safe_webhook_url("https://169.254.169.254/", ALLOW) is False
    assert safe_webhook_url("https://x.corp.internal/") is False
    assert safe_webhook_url("https://x.corp.internal/", ALLOW) is False
    assert safe_webhook_url("https://x.corp.internal/", parse_allow_hosts("*.corp.internal")) is True


def test_call_time_default_blocks_internal(fake_getaddrinfo):
    fake_getaddrinfo({"crawl.int.example.com": ["10.1.2.3"]})
    assert host_is_public("crawl.int.example.com") is False


def test_call_time_allowlisted_internal_ok(fake_getaddrinfo):
    fake_getaddrinfo({"crawl.int.example.com": ["10.1.2.3"]})
    assert host_is_public("crawl.int.example.com", ALLOW) is True


@pytest.mark.parametrize("addr", ["10.1.2.3", "192.168.1.5", "100.64.1.1", "fd12::1"])
def test_call_time_internal_ranges_ok_on_match(fake_getaddrinfo, addr):
    fake_getaddrinfo({"crawl.int.example.com": [addr]})
    assert host_is_public("crawl.int.example.com", ALLOW) is True


def test_call_time_non_match_blocked(fake_getaddrinfo):
    fake_getaddrinfo({"evilint.example.com": ["10.1.2.3"]})
    assert host_is_public("evilint.example.com", ALLOW) is False


@pytest.mark.parametrize("addr", ["169.254.169.254", "fe80::1", "127.0.0.1", "::1", "0.0.0.0",
                                  "::ffff:169.254.169.254", "224.0.0.1", "100.100.100.200",
                                  "fd00:ec2::254", "192.0.0.192", "64:ff9b::a9fe:a9fe", "240.1.1.1"])
def test_call_time_always_blocked_even_on_match(fake_getaddrinfo, addr):
    fake_getaddrinfo({"crawl.int.example.com": ["10.1.2.3", addr]})
    assert host_is_public("crawl.int.example.com", ALLOW) is False


async def test_end_to_end_proxy(clients, monkeypatch, fake_getaddrinfo):
    monkeypatch.setattr(get_settings(), "proxy_ssrf_check", True)
    fake_getaddrinfo({"crawl.int.example.com": ["10.1.2.3"]})
    r = await clients.post("/tools", json={"name": "internal", "base_url": "https://crawl.int.example.com"})
    assert r.status_code == 200
    assert (await clients.get("/call/internal/echo")).status_code == 502  # default: refused

    monkeypatch.setattr(get_settings(), "proxy_ssrf_allow_hosts", "*.int.example.com")
    assert (await clients.get("/call/internal/echo")).status_code == 200
    fake_getaddrinfo({"crawl.int.example.com": ["169.254.169.254"]})
    blocked = await clients.get("/call/internal/echo")
    assert blocked.status_code == 502 and "non-public address" in blocked.text


async def test_registration_endpoint_ip_literal_never_allowed(clients, monkeypatch):
    body = {"name": "int2", "base_url": "http://10.9.9.9"}
    assert (await clients.post("/tools", json=body)).status_code == 422
    monkeypatch.setattr(get_settings(), "proxy_ssrf_allow_hosts", "10.9.9.9")
    assert (await clients.post("/tools", json=body)).status_code == 422


async def test_registration_endpoint_internal_suffix(clients, monkeypatch):
    body = {"name": "int3", "base_url": "https://tool.corp.internal"}
    assert (await clients.post("/tools", json=body)).status_code == 422
    monkeypatch.setattr(get_settings(), "proxy_ssrf_allow_hosts", "*.corp.internal")
    assert (await clients.post("/tools", json=body)).status_code == 200
