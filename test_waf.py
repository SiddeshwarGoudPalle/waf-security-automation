import unittest

from header_check import evaluate
from waf_ip_blocklist import diff, parse_blocklist


class Tests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_blocklist(["1.2.3.4 # bad", "", "10.0.0.0/8", "1.2.3.4"]),
                         ["1.2.3.4/32", "10.0.0.0/8"])
        with self.assertRaises(ValueError):
            parse_blocklist(["not-an-ip"])

    def test_diff(self):
        self.assertEqual(diff(["a", "b"], ["b", "c"]), (["c"], ["a"]))

    def test_headers(self):
        self.assertIn("HSTS missing", evaluate({}))
        good = {"Strict-Transport-Security": "x", "Content-Security-Policy": "x",
                "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
        self.assertEqual(evaluate(good), [])


if __name__ == "__main__":
    unittest.main()
