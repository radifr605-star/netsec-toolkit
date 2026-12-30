import pathlib
import unittest

from netsec_toolkit.authlog import analyze_auth_log
from netsec_toolkit.headers import check_headers
from netsec_toolkit.password import check_password
from netsec_toolkit.subnet import calculate_subnet

SAMPLE_LOG = pathlib.Path(__file__).parent.parent / "samples" / "auth.log"


class TestSubnet(unittest.TestCase):
    def test_slash24(self):
        result = calculate_subnet("192.168.1.10/24")
        self.assertEqual(result["network_address"], "192.168.1.0")
        self.assertEqual(result["broadcast_address"], "192.168.1.255")
        self.assertEqual(result["usable_hosts"], 254)
        self.assertEqual(result["first_usable_host"], "192.168.1.1")
        self.assertEqual(result["last_usable_host"], "192.168.1.254")
        self.assertTrue(result["is_private"])

    def test_slash30(self):
        result = calculate_subnet("10.0.0.5/30")
        self.assertEqual(result["usable_hosts"], 2)
        self.assertEqual(result["network_address"], "10.0.0.4")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            calculate_subnet("pas-une-ip/24")


class TestHeaders(unittest.TestCase):
    def test_partial_headers_case_insensitive(self):
        report = check_headers({"x-content-type-options": "nosniff",
                                "X-Frame-Options": "DENY"})
        self.assertEqual(report["score"], "2/6")
        missing = {item["header"] for item in report["missing"]}
        self.assertIn("Content-Security-Policy", missing)

    def test_no_headers(self):
        self.assertEqual(check_headers({})["score_percent"], 0)


class TestAuthLog(unittest.TestCase):
    def test_sample_log(self):
        with open(SAMPLE_LOG, encoding="utf-8") as fh:
            report = analyze_auth_log(fh, threshold=5)
        self.assertEqual(report["total_failed"], 7)
        self.assertEqual(report["total_accepted"], 2)
        self.assertEqual(report["suspicious_ips"],
                         [{"ip": "203.0.113.10", "failed_attempts": 6}])


class TestPassword(unittest.TestCase):
    def test_strong_password(self):
        self.assertTrue(check_password("Phrase-De-Passe-2026!")["conforme"])

    def test_weak_common_password(self):
        report = check_password("password")
        self.assertFalse(report["conforme"])
        self.assertFalse(report["checks"]["pas_un_mot_de_passe_courant"])


if __name__ == "__main__":
    unittest.main()
