"""Тесты логики tcping_core (scapy мокается, Npcap не нужен)."""

import socket
from unittest.mock import patch

import pytest

from tcping_core import PingError, PingStats, ping_once, resolve_ipv4


class TestPingStats:
    def test_empty(self):
        s = PingStats()
        assert s.sent == 0 and s.received == 0
        assert s.loss_percent == 0.0
        assert s.min_rtt() is None and s.max_rtt() is None and s.avg_rtt() is None

    def test_some(self):
        s = PingStats()
        s.add_sent(); s.add_received(10.0)
        s.add_sent(); s.add_received(20.0)
        s.add_sent()  # timeout
        assert s.sent == 3 and s.received == 2
        assert abs(s.loss_percent - 100 / 3) < 1e-6
        assert s.min_rtt() == 10.0
        assert s.max_rtt() == 20.0
        assert s.avg_rtt() == 15.0


class TestResolve:
    def test_ok(self):
        with patch("socket.gethostbyname", return_value="1.2.3.4"):
            assert resolve_ipv4("example.com") == "1.2.3.4"

    def test_fail(self):
        with patch("socket.gethostbyname", side_effect=socket.gaierror("nope")):
            with pytest.raises(ValueError):
                resolve_ipv4("bad")


class FakeTCP:
    def __init__(self, flags):
        self.flags = flags


class FakeReply:
    def __init__(self, flags=None, has_tcp=True):
        self._flags = flags
        self._has_tcp = has_tcp

    def haslayer(self, layer):
        return self._has_tcp

    def getlayer(self, layer):
        return FakeTCP(self._flags)


class TestPingOnce:
    def test_synack(self):
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x12)):
            rtt = ping_once("1.2.3.4", 80, 1.0)
        assert rtt is not None and rtt >= 0

    def test_rstack(self):
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x14)):
            assert ping_once("1.2.3.4", 80, 1.0) is not None

    def test_timeout(self):
        with patch("tcping_core.sr1", return_value=None):
            assert ping_once("1.2.3.4", 80, 0.1) is None

    def test_non_tcp(self):
        with patch("tcping_core.sr1", return_value=FakeReply(has_tcp=False)):
            assert ping_once("1.2.3.4", 80, 1.0) is None

    def test_other_flags(self):
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x02)):
            assert ping_once("1.2.3.4", 80, 1.0) is None

    def test_error(self):
        with patch("tcping_core.sr1", side_effect=OSError("permission")):
            with pytest.raises(PingError):
                ping_once("1.2.3.4", 80, 1.0)