\## tcping — TCP ping через SYN/ACK



Утилита для проверки доступности узла по TCP: отправляет SYN‑пакет

на указанный порт и ждёт ответ (SYN/ACK или RST/ACK). Работает по IPv4



\- Проверка доступности по SYN/ACK (без полного TCP‑соединения)

\- Указание порта

\- N пингов (0 = бесконечно)

\- Настраиваемый таймаут и интервал между пакетами

\- Итоговая статистика: отправлено / доставлено / потери / RTT min‑avg‑max

\- Остановка в бесконечном режиме по `Ctrl‑C` с выводом статистики



\## Требования



\- Python 3.9+

\- scapy (установить через терминал):
```
python -m pip install -r requirements.txt
```

\- Npcap (установить вручную):
https://npcap.com/#download



\## Использование



Ввести:



```

python tcping.py -h

```



Вывод справки:

```

usage: tcping.py \[-h] \[-p PORT] \[-c COUNT] \[-t TIMEOUT] \[-i INTERVAL] host



TCP ping (SYN/ACK) utility



positional arguments:

&#x20; host                  Target host (IPv4)



options:

&#x20; -h, --help            show this help message and exit

&#x20; -p, --port PORT       Target port (default: 80)

&#x20; -c, --count COUNT     Number of pings, 0 = infinite (default: 4)

&#x20; -t, --timeout TIMEOUT

&#x20;                       Timeout per ping in seconds (default: 1.0)

&#x20; -i, --interval INTERVAL

&#x20;                       Interval between pings in seconds (default: 1.0)

```

\## Команды проверки (пример через PyCharm)



PyCharm открыть от имени администратора



1\) 4 пинга на локальный хост:



```

python tcping.py 127.0.0.1 -p 80 -c 4

```



2\) 4 пинга на реальный сайт



```

python tcping.py example.com -p 443 -c 4

```



3\) Бесконечный режим, остановка по Ctrl‑C



```

python tcping.py 8.8.8.8 -p 53 -c 0

```



4) Свой интервал и таймаут



```

python tcping.py 1.1.1.1 -p 443 -c 5 -i 0.5 -t 0.3

```



5\) Проверка таймаута (недоступный адрес)



```powershell

python tcping.py 10.255.255.1 -p 80 -c 3 -t 0.5

```



6\) Справка:



```

python tcping.py -h

```



\## Пример вывода



```

Ответ от 93.184.216.34:443 seq=1 время=18.42 мс

Ответ от 93.184.216.34:443 seq=2 время=17.91 мс

Ответ от 93.184.216.34:443 seq=3 время=19.05 мс

Таймаут для seq=4

\--- Статистика ---

Отправлено: 4

Доставлено: 3

Потери: 25.0%

RTT min/avg/max = 17.91/18.46/19.05 мс

```

