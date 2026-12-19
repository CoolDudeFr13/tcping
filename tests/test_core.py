import socket
from unittest.mock import patch

import pytest

from tcping_core import (
    PingError, PingStats, http_check,
    make_syn_packet, ping_once, resolve_host,
)


# PingStats

class TestPingStats:
    def test_empty(self):
        s = PingStats()
        assert s.sent == 0
        assert s.received == 0
        assert s.loss_percent == 0.0
        assert s.min_rtt() is None
        assert s.max_rtt() is None
        assert s.avg_rtt() is None

    def test_some(self):
        s = PingStats()
        s.add_sent(); s.add_received(10.0)
        s.add_sent(); s.add_received(20.0)
        s.add_sent()
        assert s.sent == 3
        assert s.received == 2
        assert abs(s.loss_percent - 100 / 3) < 1e-6
        assert s.min_rtt() == 10.0
        assert s.max_rtt() == 20.0
        assert s.avg_rtt() == 15.0


# resolve_host

class TestResolve:
    def test_v4_ok(self):
        with patch("socket.getaddrinfo",
                   return_value=[(2, 1, 6, "", ("1.2.3.4", 0))]):
            assert resolve_host("example.com") == "1.2.3.4"

    def test_v6_ok(self):
        with patch("socket.getaddrinfo",
                   return_value=[(10, 1, 6, "", ("::1", 0, 0, 0))]):
            assert resolve_host("::1", ipv6=True) == "::1"

    def test_fail(self):
        with patch("socket.getaddrinfo", side_effect=socket.gaierror("nope")):
            with pytest.raises(ValueError):
                resolve_host("bad")


# make_syn_packet

class TestMakeSynPacket:
    def test_v4(self):
        from scapy.layers.inet import IP, TCP
        pkt = make_syn_packet("1.2.3.4", 80, ipv6=False)
        assert IP in pkt
        assert pkt[IP].dst == "1.2.3.4"
        assert pkt[TCP].dport == 80
        assert int(pkt[TCP].flags) == 0x02

    def test_v6(self):
        from scapy.layers.inet6 import IPv6
        from scapy.layers.inet import TCP
        pkt = make_syn_packet("::1", 80, ipv6=True)
        assert IPv6 in pkt
        assert pkt[IPv6].dst == "::1"
        assert pkt[TCP].dport == 80


#  ping_onc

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

    def test_rstack_not_success(self):
        # Успех — только SYN/ACK. RST/ACK должен считаться таймаутом.
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x14)):
            assert ping_once("1.2.3.4", 80, 1.0) is None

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

    def test_debug_timeout(self, capsys):
        with patch("tcping_core.sr1", return_value=None):
            ping_once("1.2.3.4", 80, 1.0, debug=True)
        assert "ответа нет" in capsys.readouterr().out

    def test_debug_synack(self, capsys):
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x12)):
            ping_once("1.2.3.4", 80, 1.0, debug=True)
        assert "0x12" in capsys.readouterr().out

    def test_debug_non_tcp(self, capsys):
        with patch("tcping_core.sr1", return_value=FakeReply(has_tcp=False)):
            ping_once("1.2.3.4", 80, 1.0, debug=True)
        assert "без TCP" in capsys.readouterr().out

    def test_ipv6(self):
        with patch("tcping_core.sr1", return_value=FakeReply(flags=0x12)):
            rtt = ping_once("::1", 80, 1.0, ipv6=True)
        assert rtt is not None


# http_check

class TestHttpCheck:
    def test_ok(self):
        class R:
            status_code = 200

        with patch("tcping_core.requests.get", return_value=R()):
            status, rtt = http_check("http://example.com", 1.0)
        assert status == 200
        assert rtt >= 0

    def test_error(self):
        import requests
        with patch("tcping_core.requests.get",
                   side_effect=requests.ConnectionError("x")):
            status, rtt = http_check("http://example.com", 1.0)
        assert status is None and rtt is None
