"""Логика tcping: разрешение адреса, отправка SYN, статистика.

Этот модуль НЕ содержит argparse, print() в stdout и sys.exit —
он не зависит от интерфейса. Всё общение с пользователем — в tcping.py.
"""

import socket
import time

from scapy.all import IP, TCP, sr1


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


def resolve_ipv4(host: str) -> str:
    """Резолвит host в IPv4. Бросает ValueError при неудаче"""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        raise ValueError(f"не удалось разрешить {host!r}: {e}") from e


def ping_once(host: str, port: int, timeout: float):
    """Один SYN-пинг.
    Возвращает RTT в мс при SYN/ACK или RST/ACK, иначе None (таймаут)
    Бросает PingError при системной ошибке отправки
    """
    pkt = IP(dst=host) / TCP(dport=port, flags="S")
    start = time.perf_counter()
    try:
        reply = sr1(pkt, timeout=timeout, verbose=0)
    except Exception as e:
        raise PingError(str(e)) from e
    rtt_ms = (time.perf_counter() - start) * 1000.0

    if reply is None:
        return None
    if reply.haslayer(TCP):
        tcp = reply.getlayer(TCP)
        if (tcp.flags & 0x12) == 0x12 or (tcp.flags & 0x14) == 0x14:
            return rtt_ms
    return None