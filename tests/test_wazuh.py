import socket

import pytest

from app.config import Settings
from app.wazuh import WazuhForwarder

EVENT = {"integration": "tailwatch", "event_type": "test", "command": "whoami"}

V4 = (socket.AF_INET, socket.SOCK_DGRAM, 17, "", ("100.90.1.2", 514))
V6 = (socket.AF_INET6, socket.SOCK_DGRAM, 17, "", ("fd7a:115c:a1e0::1234", 514, 0, 0))


def forwarder(tmp_path, **kw) -> WazuhForwarder:
    return WazuhForwarder(Settings(
        _env_file=None,
        wazuh_log_path=str(tmp_path / "wazuh.json"),
        wazuh_syslog_host="wazuh.example.ts.net",
        **kw,
    ))


class FakeSocket:
    """Records what a UDP send was handed, and with which address family."""

    def __init__(self, family, kind):
        self.family = family
        self.kind = kind
        self.sent = []

    def sendto(self, msg, addr):
        self.sent.append((msg, addr))

    def close(self):
        pass


@pytest.fixture
def fake_udp(monkeypatch):
    made = []

    def make(family, kind):
        sock = FakeSocket(family, kind)
        made.append(sock)
        return sock

    monkeypatch.setattr(socket, "socket", make)
    return made


def test_dns_failure_is_reported_as_dns(tmp_path, monkeypatch):
    def boom(*a, **kw):
        raise socket.gaierror(-3, "Temporary failure in name resolution")

    monkeypatch.setattr(socket, "getaddrinfo", boom)
    fwd = forwarder(tmp_path)

    assert fwd.send(EVENT) is False
    assert "Cannot resolve the Wazuh syslog host" in fwd.last_error
    assert "wazuh.example.ts.net" in fwd.last_error
    assert "100.x.y.z" in fwd.last_error  # the actionable hint


def test_dns_failure_does_not_write_the_file(tmp_path, monkeypatch):
    """Syslog is attempted first so a retry does not duplicate file lines."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: (_ for _ in ()).throw(socket.gaierror(-3, "nope")))
    fwd = forwarder(tmp_path)

    assert fwd.send(EVENT) is False
    assert not (tmp_path / "wazuh.json").exists()


def test_resolves_once_for_many_events(tmp_path, monkeypatch, fake_udp):
    calls = []

    def getaddrinfo(host, port, **kw):
        calls.append(host)
        return [V4]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    fwd = forwarder(tmp_path)

    for _ in range(5):
        assert fwd.send(EVENT) is True

    assert len(calls) == 1, "the hostname was looked up again per event"
    assert len(fake_udp[0].sent) == 5
    # Every send goes to the resolved address, never the hostname.
    assert all(addr == ("100.90.1.2", 514) for _, addr in fake_udp[0].sent)


def test_ipv6_only_host_uses_an_ipv6_socket(tmp_path, monkeypatch, fake_udp):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [V6])
    fwd = forwarder(tmp_path)

    assert fwd.send(EVENT) is True
    assert fake_udp[0].family == socket.AF_INET6
    assert fake_udp[0].sent[0][1] == ("fd7a:115c:a1e0::1234", 514, 0, 0)


def test_ipv4_wins_when_the_host_has_both(tmp_path, monkeypatch, fake_udp):
    # <allowed-ips> on the manager is documented as the IPv4 Tailscale address,
    # so an IPv6 source would be dropped there.
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [V6, V4])
    fwd = forwarder(tmp_path)

    assert fwd.send(EVENT) is True
    assert fake_udp[0].family == socket.AF_INET
    assert fwd.resolved_address() == "100.90.1.2"


def test_failure_clears_the_cached_address(tmp_path, monkeypatch, fake_udp):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [V4])
    fwd = forwarder(tmp_path)
    assert fwd.send(EVENT) is True
    assert fwd.resolved_address() == "100.90.1.2"

    def refuse(msg, addr):
        raise OSError(111, "Connection refused")

    fake_udp[0].sendto = refuse
    assert fwd.send(EVENT) is False
    assert fwd.resolved_address() is None, "a stale address survived a failure"
    assert "Connection refused" in fwd.last_error


def test_success_clears_a_previous_error(tmp_path, monkeypatch, fake_udp):
    state = {"fail": True}

    def getaddrinfo(*a, **kw):
        if state["fail"]:
            raise socket.gaierror(-3, "Temporary failure in name resolution")
        return [V4]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    fwd = forwarder(tmp_path)

    assert fwd.send(EVENT) is False
    assert fwd.last_error
    state["fail"] = False
    assert fwd.send(EVENT) is True
    assert fwd.last_error is None


def test_file_only_forwarder_never_resolves(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: pytest.fail("resolved with no syslog host"))
    fwd = WazuhForwarder(Settings(
        _env_file=None, wazuh_log_path=str(tmp_path / "wazuh.json"), wazuh_syslog_host="",
    ))

    assert fwd.send(EVENT) is True
    assert fwd.resolved_address() is None
    assert (tmp_path / "wazuh.json").read_text().strip()
