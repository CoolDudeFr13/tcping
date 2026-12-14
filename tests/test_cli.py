"""Тесты CLI: parse_args, run, main (без реальной сети)."""

from unittest.mock import patch

import pytest

import tcping
from tcping_core import PingError, PingStats


class TestParseArgs:
    def test_defaults(self):
        a = tcping.parse_args(["example.com"])
        assert (a.host, a.port, a.count, a.timeout, a.interval) == \
               ("example.com", 80, 4, 1.0, 1.0)

    def test_all(self):
        a = tcping.parse_args(["example.com", "-p", "443", "-c", "0",
                               "-t", "2", "-i", "0.5"])
        assert (a.port, a.count, a.timeout, a.interval) == (443, 0, 2.0, 0.5)

    def test_bad_port(self):
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-p", "0"])
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-p", "99999"])

    def test_bad_count(self):
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-c", "-1"])

    def test_bad_timeout(self):
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-t", "0"])

    def test_bad_interval(self):
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-i", "-1"])


class TestRun:
    def test_ok(self):
        with patch("tcping.ping_once", side_effect=[10.0, None, 12.0]), \
             patch("tcping.time.sleep"):
            stats = tcping.run("1.2.3.4", 80, 3, 1.0, 0.0)
        assert stats.sent == 3 and stats.received == 2

    def test_infinite_keyboard(self):
        with patch("tcping.ping_once", side_effect=KeyboardInterrupt), \
             patch("tcping.time.sleep"):
            stats = tcping.run("1.2.3.4", 80, 0, 1.0, 0.0)
        assert stats.sent == 1


class TestMain:
    def test_resolve_fail(self, capsys):
        with patch("tcping.resolve_ipv4", side_effect=ValueError("bad")):
            assert tcping.main(["bad"]) == 2
        assert "Ошибка" in capsys.readouterr().err

    def test_ping_error(self, capsys):
        with patch("tcping.resolve_ipv4", return_value="1.2.3.4"), \
             patch("tcping.run", side_effect=PingError("no npcap")):
            assert tcping.main(["example.com", "-c", "1"]) == 3
        assert "Npcap" in capsys.readouterr().err

    def test_ok(self, capsys):
        s = PingStats(); s.add_sent(); s.add_received(5.0)
        with patch("tcping.resolve_ipv4", return_value="1.2.3.4"), \
             patch("tcping.run", return_value=s):
            assert tcping.main(["example.com"]) == 0
        out = capsys.readouterr().out
        assert "Отправлено: 1" in out and "RTT" in out

    def test_ok_no_rtts(self, capsys):
        s = PingStats(); s.add_sent()
        with patch("tcping.resolve_ipv4", return_value="1.2.3.4"), \
             patch("tcping.run", return_value=s):
            assert tcping.main(["example.com"]) == 0
        assert "нет успешных ответов" in capsys.readouterr().out