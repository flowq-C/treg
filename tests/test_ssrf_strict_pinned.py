"""The operator allow-list opens internal hosts to tool relay connections only; a strict pinned
connection (OAuth client-metadata fetch) never dials a non-public address."""

import socket

import httpcore
import pytest

from treg.config import get_settings
from treg.infra.upstream import ssrf

from test_ssrf_pinned_connection import _Network


@pytest.fixture
def allow_listed_internal_host(monkeypatch):
    monkeypatch.setattr(get_settings(), "proxy_ssrf_check", True)
    monkeypatch.setattr(get_settings(), "proxy_ssrf_allow_hosts", "internal.test")

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)


async def test_strict_pinned_refuses_allow_listed_internal_host(allow_listed_internal_host):
    network = _Network({"10.1.2.3": "connect"})
    backend = ssrf._PinnedBackend(network, always=True)
    with pytest.raises(httpcore.ConnectError):
        await backend.connect_tcp("internal.test", 443, timeout=2.0)
    assert network.dialed == []


async def test_tool_pinned_reaches_allow_listed_internal_host(allow_listed_internal_host):
    network = _Network({"10.1.2.3": "connect"})
    backend = ssrf._PinnedBackend(network, always=False)
    stream = await backend.connect_tcp("internal.test", 443, timeout=2.0)
    assert stream.address == "10.1.2.3"


async def test_concurrent_lookups_keep_their_own_verdict(monkeypatch):
    import asyncio
    import time

    def slow_resolve(host, port, *args, **kwargs):
        time.sleep(0.2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_resolve)
    strict = ssrf.host_is_public
    allowing = lambda h: ssrf.host_is_public(h, ("internal.test",))  # noqa: E731

    verdicts = await asyncio.gather(
        ssrf.host_is_public_async("internal.test", strict),
        ssrf.host_is_public_async("internal.test", allowing))

    assert verdicts == [False, True]
    assert not ssrf._inflight


async def test_concurrent_address_lookups_keep_their_own_allow_list(monkeypatch):
    import asyncio
    import time

    def slow_resolve(host, port, *args, **kwargs):
        time.sleep(0.2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_resolve)

    strict, allowing = await asyncio.gather(
        ssrf.public_addresses_async("internal.test", ()),
        ssrf.public_addresses_async("internal.test", ("internal.test",)))

    assert strict == ()
    assert allowing == ("10.1.2.3",)


async def test_address_lookup_without_an_allow_list_argument_is_strict(monkeypatch):
    monkeypatch.setattr(get_settings(), "proxy_ssrf_allow_hosts", "internal.test")

    def resolve(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)

    assert await ssrf.public_addresses_async("internal.test") == ()
