import unittest

from detector import analyser_url, analyser_url_details


class TestPhishingDetector(unittest.TestCase):
    def test_rejects_empty_input(self):
        with self.assertRaises(ValueError):
            analyser_url_details(" ")

    def test_rejects_url_without_supported_scheme(self):
        with self.assertRaises(ValueError):
            analyser_url_details("example.com")

    def test_https_domain_has_low_score(self):
        score, level = analyser_url("https://example.com")
        self.assertEqual(score, 0)
        self.assertEqual(level, "FAIBLE")

    def test_http_adds_indicator(self):
        result = analyser_url_details("http://example.com")
        self.assertEqual(result["score"], 1)
        self.assertTrue(any("HTTP" in item for item in result["indicators"]))

    def test_suspicious_keyword_is_detected(self):
        result = analyser_url_details("https://example.com/login")
        self.assertGreaterEqual(result["score"], 1)
        self.assertTrue(any("login" in item for item in result["indicators"]))

    def test_ip_address_is_detected(self):
        result = analyser_url_details("https://192.0.2.10")
        self.assertTrue(any("adresse IP" in item for item in result["indicators"]))

    def test_long_url_is_detected(self):
        result = analyser_url_details("https://example.com/" + "a" * 80)
        self.assertTrue(any("longue" in item for item in result["indicators"]))

    def test_high_score_is_classified_as_high(self):
        result = analyser_url_details("http://192.0.2.10/login/verify/account/password")
        self.assertEqual(result["niveau"], "ÉLEVÉ")


if __name__ == "__main__":
    unittest.main()
