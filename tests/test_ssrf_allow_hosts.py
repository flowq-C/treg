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


# --- register items #4/#13 (typos logged), #5/#12 (allow-list use logged), #11, #14, #16 ---

@pytest.mark.parametrize("addr", ["0.1.2.3", "192.0.2.5", "198.51.100.7", "203.0.113.9", "198.18.0.1",
                                  "192.0.0.8", "192.88.99.1", "2001:db8::1", "100::1"])
def test_call_time_special_purpose_ranges_blocked_even_on_match(fake_getaddrinfo, addr):
    fake_getaddrinfo({"crawl.int.example.com": [addr]})
    assert host_is_public("crawl.int.example.com", ALLOW) is False


def test_parse_logs_dropped_entries(caplog):
    with caplog.at_level("WARNING", logger="treg.infra.upstream.ssrf"):
        assert parse_allow_hosts("*, ok.example, a*b.example") == ("ok.example",)
    msgs = " ".join(r.getMessage() for r in caplog.records)
    assert "'*'" in msgs and "'a*b.example'" in msgs and "ok.example" not in msgs


def test_allow_list_use_is_logged(fake_getaddrinfo, caplog):
    fake_getaddrinfo({"crawl.int.example.com": ["10.1.2.3"]})
    with caplog.at_level("INFO", logger="treg.infra.upstream.ssrf"):
        assert host_is_public("crawl.int.example.com", ALLOW) is True
    assert any("allow-list" in r.getMessage() and "crawl.int.example.com" in r.getMessage() for r in caplog.records)


def test_public_host_does_not_log_allow_list_use(fake_getaddrinfo, caplog):
    fake_getaddrinfo({"crawl.int.example.com": ["93.184.216.34"]})
    with caplog.at_level("INFO", logger="treg.infra.upstream.ssrf"):
        assert host_is_public("crawl.int.example.com", ALLOW) is True
    assert not caplog.records


def test_nat64_block_pinned_to_stdlib_reserved_flag():
    import ipaddress
    # the NAT64 refusal relies on ip.is_reserved; if a Python release changes that, this fails first
    assert ipaddress.ip_address("64:ff9b::a9fe:a9fe").is_reserved


def test_webhook_checks_ignore_allow_list_by_default():
    # webhook call sites pass no allow-list (health.py, signup.py, mcp_oauth.py): internal literals/suffixes stay refused
    assert safe_webhook_url("https://10.0.0.5/") is False
    assert safe_webhook_url("https://x.corp.internal/") is False
    assert safe_webhook_url("https://[::ffff:10.0.0.5]/") is False
