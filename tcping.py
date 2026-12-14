#!/usr/bin/env python3

import argparse
import sys
import time

from tcping_core import PingError, PingStats, ping_once, resolve_ipv4


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="tcping",
        description="TCP ping через SYN/ACK (IPv4).",
    )
    parser.add_argument("host", help="IPv4-адрес или доменное имя")
    parser.add_argument("-p", "--port", type=int, default=80,
                        help="TCP-порт 1..65535 (по умолчанию 80)")
    parser.add_argument("-c", "--count", type=int, default=4,
                        help="Кол-во пингов, 0 = бесконечно (по умолчанию 4)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Таймаут одного пинга, сек (по умолчанию 1.0)")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="Интервал между пингами, сек (по умолчанию 1.0)")

    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error("--port должен быть в диапазоне 1..65535")
    if args.count < 0:
        parser.error("--count не может быть отрицательным (0 = бесконечно)")
    if args.timeout <= 0:
        parser.error("--timeout должен быть > 0")
    if args.interval < 0:
        parser.error("--interval не может быть отрицательным")
    return args


def run(target_ip, port, count, timeout, interval):
    stats = PingStats()
    max_count = float("inf") if count == 0 else count
    seq = 0
    try:
        while seq < max_count:
            seq += 1
            stats.add_sent()
            rtt = ping_once(target_ip, port, timeout)
            if rtt is not None:
                stats.add_received(rtt)
                print(f"Ответ от {target_ip}:{port} seq={seq} время={rtt:.2f} мс")
            else:
                print(f"Таймаут для seq={seq}")
            if seq < max_count:
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\n--- Статистика ---")
    return stats


def print_stats(stats: PingStats) -> None:
    print(f"Отправлено: {stats.sent}")
    print(f"Доставлено: {stats.received}")
    print(f"Потери: {stats.loss_percent:.1f}%")
    if stats.rtts:
        print(f"RTT min/avg/max = "
              f"{stats.min_rtt():.2f}/{stats.avg_rtt():.2f}/{stats.max_rtt():.2f} мс")
    else:
        print("RTT: нет успешных ответов")


def main(argv=None) -> int:
    args = parse_args(argv)

    try:
        target_ip = resolve_ipv4(args.host)
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 2

    try:
        stats = run(target_ip, args.port, args.count, args.timeout, args.interval)
    except PingError as e:
        print(f"Ошибка отправки пакета: {e}", file=sys.stderr)
        print("На Windows нужен драйвер Npcap и запуск от администратора.",
              file=sys.stderr)
        return 3

    print_stats(stats)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)