#!/usr/bin/env python3

import argparse
import sys
import time

from tcping_core import PingError, PingStats, ping_once, resolve_host, http_check


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="tcping",
        description="TCP ping через SYN/ACK (IPv4).",
    )
    parser.add_argument("host", nargs="?", default=None,
                        help="IPv4-адрес или доменное имя (или используйте --targets)")
    parser.add_argument("-p", "--port", type=int, default=80,
                        help="TCP-порт 1..65535 (по умолчанию 80)")
    parser.add_argument("-c", "--count", type=int, default=4,
                        help="Кол-во пингов, 0 = бесконечно (по умолчанию 4)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Таймаут одного пинга, сек (по умолчанию 1.0)")
    parser.add_argument("-i", "--interval", type=float, default=1.0,
                        help="Интервал между пингами, сек (по умолчанию 1.0)")
    parser.add_argument("-d", "--debug", action="store_true",
                        help="Debug-режим: печатать детали пакетов")
    parser.add_argument("--http", action="store_true",
                        help="HTTP-режим: проверять URL, а не TCP-порт")
    parser.add_argument("--targets",
        help="Список целей через запятую: host:port,host:port,... "
             "или просто host (тогда берётся -p). Для IPv6 — [::1]:80")
    parser.add_argument("-6", "--ipv6", action="store_true",
        help="Использовать IPv6 (по умолчанию IPv4)")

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


def parse_targets(spec: str, default_port: int, ipv6: bool = False):
    """Разбирает строку --targets в список (host, port)

    Формат:
      - host:port   (IPv4/домен) или host
      - [::1]:80    (IPv6, скобки обязательны при указании порта)
      - host    (берётся default_port)
    """
    result = []
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if ipv6:
            if item.startswith("["):
                host_part, _, rest = item.partition("]")
                host = host_part[1:]
                port = int(rest[1:]) if rest.startswith(":") else default_port
            else:
                host = item
                port = default_port
        else:
            if ":" in item:
                host, _, port_s = item.partition(":")
                try:
                    port = int(port_s)
                except ValueError:
                    raise ValueError(f"неверный порт в {item!r}")
            else:
                host = item
                port = default_port
        result.append((host, port))
    return result


def http_ping(host, port, timeout, debug=False, ipv6=False):
    """HTTP-пинг. Возвращает RTT при статусе 2xx/3xx, иначе None."""
    if ipv6:
        url = f"http://[{host}]:{port}/"
    else:
        url = f"http://{host}:{port}/"
    status, rtt = http_check(url, timeout)
    if debug:
        print(f"[debug] HTTP GET {url} - status={status}, rtt={rtt}")
    if status is not None and 200 <= status < 400:
        return rtt
    return None


def run(target_ip, port, count, timeout, interval,
        ping_func=None, debug=False, ipv6=False):
    if ping_func is None:
        ping_func = ping_once
    stats = PingStats()
    max_count = float("inf") if count == 0 else count
    seq = 0
    try:
        while seq < max_count:
            seq += 1
            stats.add_sent()
            rtt = ping_func(target_ip, port, timeout, debug=debug, ipv6=ipv6)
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

    if not args.targets and not args.host:
        print("Ошибка: укажите host или --targets", file=sys.stderr)
        return 2

    try:
        if args.targets:
            targets = parse_targets(args.targets, args.port, ipv6=args.ipv6)
        else:
            targets = [(args.host, args.port)]
    except ValueError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 2

    ping_func = http_ping if args.http else ping_once

    exit_code = 0
    for host, port in targets:
        if args.http:
            target = host
        else:
            try:
                target = resolve_host(host, ipv6=args.ipv6)
            except ValueError as e:
                print(f"Ошибка: {e}", file=sys.stderr)
                exit_code = 2
                continue

        if args.targets:
            print(f"--- {host}:{port} ---")

        try:
            stats = run(target, port, args.count, args.timeout, args.interval,
                        ping_func=ping_func, debug=args.debug, ipv6=args.ipv6)
        except PingError as e:
            print(f"Ошибка отправки пакета: {e}", file=sys.stderr)
            print("Подсказка: на Windows нужен драйвер Npcap и запуск от администратора.",
                  file=sys.stderr)
            exit_code = 3
            continue

        print_stats(stats)

    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)