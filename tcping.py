#!/usr/bin/env python3
"""
tcping — TCP ping через SYN/ACK.
Поддерживает IPv4, указание порта, N пингов (0 это неограниченно),
таймаут, интервал и статистику по Ctrl‑C
"""

import argparse
import socket
import sys
import time

from scapy.all import IP, TCP, sr1

from stats import PingStats


def parse_args():
    parser = argparse.ArgumentParser(description="TCP ping (SYN/ACK) utility")
    parser.add_argument("host", help="Target host (IPv4)")
    parser.add_argument(
        "-p", "--port", type=int, default=80,
        help="Target port (default: 80)"
    )
    parser.add_argument(
        "-c", "--count", type=int, default=4,
        help="Number of pings, 0 = infinite (default: 4)"
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=1.0,
        help="Timeout per ping in seconds (default: 1.0)"
    )
    parser.add_argument(
        "-i", "--interval", type=float, default=1.0,
        help="Interval between pings in seconds (default: 1.0)"
    )
    return parser.parse_args()


def resolve_ipv4(host: str) -> str:
    """Принудительно резолвим имя в IPv4-адрес"""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        print(f"Не удалось разрешить {host}: {e}", file=sys.stderr)
        sys.exit(1)


def ping_once(host: str, port: int, timeout: float):
    """
    Отправляет один SYN-пакет и ждёт ответ.
    Возвращает RTT в миллисекундах или None, если ответа не было
    """
    pkt = IP(dst=host) / TCP(dport=port, flags="S")
    start = time.perf_counter()
    reply = sr1(pkt, timeout=timeout, verbose=0)
    rtt_ms = (time.perf_counter() - start) * 1000.0

    if reply is None:
        return None

    # Любой TCP-ответ (SYN+ACK или RST+ACK) означает, что хост онлайн.
    # Если нужен строго SYN+ACK, проверяйте только flags & 0x12 == 0x12.
    if reply.haslayer(TCP):
        tcp = reply.getlayer(TCP)
        if (tcp.flags & 0x12) == 0x12 or (tcp.flags & 0x14) == 0x14:
            return rtt_ms

    return None


def main():
    args = parse_args()
    target_ip = resolve_ipv4(args.host)

    stats = PingStats()
    # count = 0 или отрицательное → бесконечный режим
    max_count = float("inf") if args.count <= 0 else args.count

    seq = 0
    try:
        while seq < max_count:
            seq += 1
            stats.add_sent()

            rtt = ping_once(target_ip, args.port, args.timeout)

            if rtt is not None:
                stats.add_received(rtt)
                print(
                    f"Ответ от {target_ip}:{args.port} "
                    f"seq={seq} время={rtt:.2f} мс"
                )
            else:
                print(f"Таймаут для seq={seq}")

            if seq < max_count:
                time.sleep(args.interval)

    except KeyboardInterrupt:
        print("\n--- Статистика ---")
    finally:
        print(f"Отправлено: {stats.sent}")
        print(f"Доставлено: {stats.received}")
        print(f"Потери: {stats.loss_percent:.1f}%")
        if stats.rtts:
            print(
                f"RTT min/avg/max = "
                f"{stats.min_rtt():.2f}/{stats.avg_rtt():.2f}/{stats.max_rtt():.2f} мс"
            )
        else:
            print("RTT: нет успешных ответов")


if __name__ == "__main__":
    main()