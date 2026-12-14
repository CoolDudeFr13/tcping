class PingStats:
    """Собирает данные о пингах и считает итоговые метрики"""

    def __init__(self):
        self.sent = 0           # всего отправлено
        self.received = 0       # всего получено ответов
        self.rtts = []          # времена ответа в миллисекундах

    def add_sent(self):
        self.sent += 1

    def add_received(self, rtt_ms: float):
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