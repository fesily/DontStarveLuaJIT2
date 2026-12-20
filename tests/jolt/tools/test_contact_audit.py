import unittest

from contact_audit import analyze


class ContactAudit(unittest.TestCase):
    row = dict(context="3", notifications=14)
    text = """JCTX 3 JPROBE 1 4 4 4
JCTX 3 JAUDIT 0 0 9 0
JCTX 3 JAUDIT 0 1 1 1
JCTX 3 JAUDIT 1 1 1 1
JCTX 3 JAUDIT 2 2 2 1
JCTX 3 JAUDIT 3 3 1 1
JCTX 1 JAUDIT 0 0 5 5
JPAIR 1 0 0 0
JPAIR 2 1 0 0
JPAIR 3 0 2 0
JPAIR 4 2 2 0
JPAIR 5 0 0 0
JPAIR 6 2 0 0
JPAIR 7 0 0 1
JPAIR 8 0 0 0
"""

    def test_late_subscription(self):
        result = analyze(self.text, self.row)
        self.assertEqual((result["would_drop"], result["missed"], result["changed"]), (10, 1, 1))

    def test_incomplete_evidence(self):
        for old, new in (("1 4 4 4", "0 4 4 4"), ("1 4 4 4", "1 5 4 4"),
                         ("0 0 9 0", "0 0 8 0"), ("0 1 1 1", "0 1 1 0"),
                         ("JPAIR 5 0", "JPAIR 5 1"), ("JPAIR 7 0 0 1", "JPAIR 7 0 0 0")):
            with self.subTest(new=new), self.assertRaises(ValueError):
                analyze(self.text.replace(old, new), self.row)
