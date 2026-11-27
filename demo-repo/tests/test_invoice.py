import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import format_total, invoice


class TestInvoice(unittest.TestCase):
    def test_total_label(self):
        self.assertEqual(invoice.total_label(), 'Total: $10')

    def test_format_total_int(self):
        self.assertEqual(format_total(3), 'Total: $3')


if __name__ == "__main__":
    unittest.main()
