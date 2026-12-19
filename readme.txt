TCPING — TCP ping через SYN/ACK

АВТОР: Дудин Георгий ФТ-203
ЗАДАЧА: «Сетевые утилиты (tcping)»

ОПИСАНИЕ
Утилита для проверки доступности узла по TCP. Отправляет SYN-пакет
на указанный порт и ждёт ответ (SYN/ACK или RST/ACK). Работает по IPv4.
Без socket.connect(), то есть полное TCP-соединение не устанавливается.

ФИЧИ
- Проверка доступности по SYN/ACK (без полного TCP-соединения).
- Указание порта (-p).
- N пингов, бесконечно пингов (-c 0).
- Настраиваемый таймаут (-t) и интервал (-i).
- Итоговая статистика: отправлено / доставлено / потери / RTT min-avg-max.
- Остановка в бесконечном режиме по Ctrl-C с выводом статистики.
- Справка: tcping.py -h / --help.

- Debug-режим (-d/--debug): печатать детали пакетов.
- HTTP-режим (--http): проверка URL (2xx/3xx = успех).
- Несколько целей (--targets): host:port,host:port,...
- Поддержка IPv6 (-6/--ipv6).

ТРЕБОВАНИЯ
- Python 3.9+
- scapy (установить через терминал):
python -m pip install -r requirements.txt
- Npcap (установить вручную): https://npcap.com/#download
- Запуск PyСharm в режим администратора

ИСПОЛЬЗОВАНИЕ
    python tcping.py <host> [-p PORT] [-c COUNT] [-t TIMEOUT] [-i INTERVAL]

Аргументы:
    host             IPv4-адрес или доменное имя
    -p, --port       TCP-порт 1..65535 (по умолчанию 80)
    -c, --count      Кол-во пингов, 0 = бесконечно (по умолчанию 4)
    -t, --timeout    Таймаут одного пинга, сек (по умолчанию 1.0)
    -i, --interval   Интервал между пингами, сек (по умолчанию 1.0)

    -d, --debug      Debug-режим
    --http           HTTP-режим
    --targets        Список целей через запятую; IPv6: [::1]:80
    -6, --ipv6       Использовать IPv6

ПРИМЕРЫ (Windows, терминал PyCharm, PyCharm запущен от администратора)
1) 4 пинга на локальный хост:
      python tcping.py 127.0.0.1 -p 80 -c 4

2) 4 пинга на реальный сайт (443):
      python tcping.py example.com -p 443 -c 4

3) Бесконечный режим, остановка по Ctrl-C:
      python tcping.py 8.8.8.8 -p 53 -c 0

4) Свой интервал и таймаут:
      python tcping.py 1.1.1.1 -p 443 -c 5 -i 0.5 -t 0.3

5) Проверка таймаута (недоступный адрес):
      python tcping.py 10.255.255.1 -p 80 -c 3 -t 0.5

6) Справка:
      python tcping.py -h


7) Debug на закрытом порту:
     python tcping.py 127.0.0.1 -p 12345 -c 1 -d
8) HTTP-режим:
     python tcping.py example.com -p 80 --http -c 3
9) Несколько целей:
     python tcping.py --targets 8.8.8.8:53,1.1.1.1:443 -c 2
10) IPv6:
     python tcping.py ::1 -p 80 -c 3 -6

ЗАПУСК ТЕСТОВ С ПОКРЫТИЕМ
    python -m pytest --cov=tcping_core --cov=tcping --cov-report=term-missing

Ожидаемое покрытие: >= 80%