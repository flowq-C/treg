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
