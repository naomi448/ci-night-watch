"""Tiny seeded demo project watched by CI Night Watch."""


def format_total(amount) -> str:
    return f"Total: ${amount}"


class Invoice:
    def __init__(self, amount):
        self.amount = amount

    def total_label(self) -> str:
        return format_total(self.amount)


invoice = Invoice(10)
