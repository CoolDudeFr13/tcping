from unittest.mock import patch

import pytest

import tcping
from tcping_core import PingError, PingStats


# parse_args

class TestParseArgs:
    def test_defaults(self):
        a = tcping.parse_args(["example.com"])
        assert a.host == "example.com"
        assert a.port == 80
        assert a.count == 4
        assert a.timeout == 1.0
        assert a.interval == 1.0
        assert a.debug is False
        assert a.http is False
        assert a.ipv6 is False
        assert a.targets is None

    def test_all_flags(self):
        a = tcping.parse_args([
            "example.com", "-p", "443", "-c", "0",
            "-t", "2", "-i", "0.5", "-d", "--http", "-6"
        ])
        assert a.port == 443
        assert a.count == 0
        assert a.timeout == 2.0
        assert a.interval == 0.5
        assert a.debug is True
        assert a.http is True
        assert a.ipv6 is True

    def test_bad_port_zero(self):
        with pytest.raises(SystemExit):
            tcping.parse_args(["example.com", "-p", "0"])

    def test_bad_port_high(self):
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

    def test_targets_flag(self):
        a = tcping.parse_args(["x", "--targets", "a:1,b:2"])
        assert a.targets == "a:1,b:2"


# parse_targets

class TestParseTargets:
    def test_ipv4_with_port(self):
        assert tcping.parse_targets("8.8.8.8:53,1.1.1.1:443", 80) == [
            ("8.8.8.8", 53), ("1.1.1.1", 443)
        ]

    def test_ipv4_default_port(self):
        assert tcping.parse_targets("example.com,8.8.8.8:53", 80) == [
            ("example.com", 80), ("8.8.8.8", 53)
        ]

    def test_ipv6_with_port(self):
        assert tcping.parse_targets("[::1]:80,[2001:db8::1]:443", 80, ipv6=True) == [
            ("::1", 80), ("2001:db8::1", 443)
        ]

    def test_ipv6_default_port(self):
        assert tcping.parse_targets("::1", 80, ipv6=True) == [("::1", 80)]

    def test_bad_port(self):
        with pytest.raises(ValueError):
            tcping.parse_targets("host:notanumber", 80)

    def test_empty_items(self):
        assert tcping.parse_targets("a:1, ,b:2", 80) == [("a", 1), ("b", 2)]


# http_ping

class TestHttpPing:
    def test_ipv4_url(self):
        with patch("tcping.http_check", return_value=(200, 1.0)) as m:
            r = tcping.http_ping("example.com", 80, 1.0)
        m.assert_called_once_with("http://example.com:80/", 1.0)
        assert r == 1.0

    def test_ipv6_url(self):
        with patch("tcping.http_check", return_value=(200, 1.0)) as m:
            tcping.http_ping("::1", 80, 1.0, ipv6=True)
        m.assert_called_once_with("http://[::1]:80/", 1.0)

    def test_status_5xx_is_failure(self):
        with patch("tcping.http_check", return_value=(500, 10.0)):
            assert tcping.http_ping("example.com", 80, 1.0) is None

    def test_connection_error(self):
        with patch("tcping.http_check", return_value=(None, None)):
            assert tcping.http_ping("example.com", 80, 1.0) is None

    def test_debug(self, capsys):
        with patch("tcping.http_check", return_value=(200, 1.0)):
            tcping.http_ping("example.com", 80, 1.0, debug=True)
        assert "[debug]" in capsys.readouterr().out


#run

class TestRun:
    def test_ok(self):
        with patch("tcping.ping_once", side_effect=[10.0, None, 12.0]), \
             patch("tcping.time.sleep"):
            stats = tcping.run("1.2.3.4", 80, 3, 1.0, 0.0)
        assert stats.sent == 3
        assert stats.received == 2

    def test_infinite_ctrl_c(self):
        with patch("tcping.ping_once", side_effect=KeyboardInterrupt), \
             patch("tcping.time.sleep"):
            stats = tcping.run("1.2.3.4", 80, 0, 1.0, 0.0)
        assert stats.sent == 1

    def test_custom_ping_func(self):
        called = []

        def fake(host, port, timeout, debug=False, ipv6=False):
            called.append((host, port, ipv6))
            return 5.0

        with patch("tcping.time.sleep"):
            stats = tcping.run("1.2.3.4", 80, 1, 1.0, 0.0,
                               ping_func=fake, ipv6=True)
        assert stats.received == 1
        assert called == [("1.2.3.4", 80, True)]


# print_stats

class TestPrintStats:
    def test_with_rtts(self, capsys):
        s = PingStats()
        s.add_sent(); s.add_received(10.0)
        tcping.print_stats(s)
        out = capsys.readouterr().out
        assert "Отправлено: 1" in out
        assert "RTT min/avg/max" in out

    def test_without_rtts(self, capsys):
        s = PingStats()
        s.add_sent()
        tcping.print_stats(s)
        assert "нет успешных ответов" in capsys.readouterr().out


# main

class TestMain:
    def test_single_target_ok(self):
        s = PingStats(); s.add_sent(); s.add_received(5.0)
        with patch("tcping.resolve_host", return_value="1.2.3.4"), \
             patch("tcping.run", return_value=s):
            assert tcping.main(["example.com"]) == 0

    def test_resolve_fail(self, capsys):
        with patch("tcping.resolve_host", side_effect=ValueError("bad")):
            assert tcping.main(["bad"]) == 2
        assert "Ошибка" in capsys.readouterr().err

    def test_ping_error(self, capsys):
        with patch("tcping.resolve_host", return_value="1.2.3.4"), \
             patch("tcping.run", side_effect=PingError("no npcap")):
            assert tcping.main(["example.com", "-c", "1"]) == 3
        assert "Npcap" in capsys.readouterr().err

    def test_http_mode(self):
        s = PingStats()
        with patch("tcping.resolve_host", return_value="1.2.3.4"), \
             patch("tcping.run", return_value=s) as run_mock:
            tcping.main(["example.com", "--http", "-c", "1"])
        assert run_mock.call_args.kwargs["ping_func"] is tcping.http_ping

    def test_targets_mode(self):
        s = PingStats()
        with patch("tcping.resolve_host", return_value="1.2.3.4") as r, \
             patch("tcping.run", return_value=s) as run_mock:
            rc = tcping.main(["--targets", "8.8.8.8:53,1.1.1.1:443", "-c", "1"])
        assert rc == 0
        assert r.call_count == 2
        assert run_mock.call_count == 2

    def test_targets_bad_spec(self, capsys):
        rc = tcping.main(["--targets", "host:bad", "-c", "1"])
        assert rc == 2
        assert "Ошибка" in capsys.readouterr().err

    def test_ipv6_mode(self):
        s = PingStats()
        with patch("tcping.resolve_host", return_value="::1") as r, \
             patch("tcping.run", return_value=s) as run_mock:
            tcping.main(["::1", "-6", "-c", "1"])
        assert r.call_args.kwargs["ipv6"] is True
        assert run_mock.call_args.kwargs["ipv6"] is True

    def test_no_host_no_targets(self, capsys):
        rc = tcping.main([])
        assert rc == 2
        assert "Ошибка" in capsys.readouterr().err
