"""Логика tcping: разрешение адреса, отправка SYN, статистика.

Этот модуль НЕ содержит argparse, print() в stdout и sys.exit —
он не зависит от интерфейса. Всё общение с пользователем — в tcping.py.
"""

import socket
import time
import requests

from scapy.all import IP, TCP, sr1
from scapy.layers.inet6 import IPv6


class PingError(Exception):
    """Не удалось отправить/принять пакет (нет прав, нет драйвера Npcap и т.п.)"""


class PingStats:
    """Сбор и расчёт статистики пингов."""

    def __init__(self):
        self.sent = 0
        self.received = 0
        self.rtts = []

    def add_sent(self) -> None:
        self.sent += 1

    def add_received(self, rtt_ms: float) -> None:
        self.received += 1
        self.rtts.append(rtt_ms)

    @property
    def loss_percent(self) -> float:
        if self.sent == 0:
            return 0.0
        return (self.sent - self.received) / self.sent * 100.0

    def min_rtt(self):
        return min(self.rtts) if self.rtts else None

    def max_rtt(self):
        return max(self.rtts) if self.rtts else None

    def avg_rtt(self):
        return sum(self.rtts) / len(self.rtts) if self.rtts else None


def resolve_host(host: str, ipv6: bool = False) -> str:
    """Резолвит host в IPv4 или IPv6. Бросает ValueError при неудаче."""
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
        return infos[0][4][0]
    except socket.gaierror as e:
        raise ValueError(f"не удалось разрешить {host!r}: {e}") from e


def make_syn_packet(host: str, port: int, ipv6: bool = False):
    """Собирает SYN-пакет для IPv4 или IPv6."""
    if ipv6:
        return IPv6(dst=host) / TCP(dport=port, flags="S")
    return IP(dst=host) / TCP(dport=port, flags="S")


def ping_once(host: str, port: int, timeout: float,
              debug: bool = False, ipv6: bool = False):
    """Один SYN-пинг. Возвращает RTT в мс при SYN/ACK, иначе None."""
    pkt = make_syn_packet(host, port, ipv6=ipv6)
    start = time.perf_counter()
    try:
        reply = sr1(pkt, timeout=timeout, verbose=0, chainCC=True)
    except Exception as e:
        raise PingError(str(e)) from e
    rtt_ms = (time.perf_counter() - start) * 1000.0

    if reply is None:
        if debug:
            print(f"[debug] {host}:{port} — ответа нет")
        return None

    if reply.haslayer(TCP):
        tcp = reply.getlayer(TCP)
        flags = int(tcp.flags)
        if debug:
            print(f"[debug] {host}:{port} — TCP flags=0x{flags:02x}")
        if (flags & 0x12) == 0x12:
            return rtt_ms
        return None

    if debug:
        print(f"[debug] {host}:{port} — ответ без TCP-слоя")
    return None


def http_check(url: str, timeout: float):
    """Возвращает (status_code, rtt_ms) или (None, None) при ошибке"""
    start = time.perf_counter()
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=False)
        rtt_ms = (time.perf_counter() - start) * 1000.0
        return r.status_code, rtt_ms
    except requests.RequestException:
        return None, None
