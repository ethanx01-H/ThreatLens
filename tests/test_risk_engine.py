import unittest

from risk_engine import calculate_domain_risk, calculate_ip_risk, get_triage_label


class KnownGoodContextTests(unittest.TestCase):
    def test_known_good_context_does_not_override_direct_malicious_evidence(self):
        result = calculate_ip_risk(
            ipinfo={"asn": "AS15169", "isp": "Google LLC"},
            otx={"pulse_count": 0, "malware_count": 0, "status": "SUCCESS"},
            abuseipdb={"abuse_confidence_score": 0, "total_reports": 0, "is_whitelisted": False,
                       "status": "SUCCESS"},
            vt={"malicious": 10, "suspicious": 0, "harmless": 0, "undetected": 0,
                "status": "SUCCESS"},
            shodan={"vulns": [], "status": "SUCCESS"},
            threatfox={"ioc_count": 0, "iocs": [], "status": "SUCCESS"},
            urlhaus={"is_listed": False, "status": "SUCCESS"},
        )

        self.assertTrue(result["is_known_good"])
        self.assertEqual(result["score"], 80)
        self.assertEqual(result["classification"], "CRITICAL")
        self.assertTrue(any("Urgent analyst review" in action for action in result["recommended_actions"]))
        self.assertFalse(any("No action required" in action for action in result["recommended_actions"]))

    def test_known_good_context_does_not_suppress_passive_otx_signal(self):
        result = calculate_domain_risk(
            domain="google.com",
            otx={"pulse_count": 0, "malware_count": 2, "url_count": 0, "status": "SUCCESS"},
        )

        self.assertTrue(result["is_known_good"])
        otx_signal = next(signal for signal in result["signals"] if signal["source"] == "OTX")
        self.assertEqual(otx_signal["weight"], 4)
        self.assertIn("Known-good context:", result["mitigations"][0])

    def test_abuseipdb_whitelist_does_not_subtract_threat_score(self):
        base = {
            "abuse_confidence_score": 75,
            "total_reports": 12,
            "status": "SUCCESS",
        }
        false_result = calculate_ip_risk(abuseipdb={**base, "is_whitelisted": False})
        true_result = calculate_ip_risk(abuseipdb={**base, "is_whitelisted": True})

        self.assertEqual(false_result["score"], true_result["score"])
        self.assertTrue(any("whitelisted" in item.lower() for item in true_result["mitigations"]))


class TriageLabelTests(unittest.TestCase):
    def test_verdicts_map_to_analyst_priorities(self):
        self.assertEqual(get_triage_label("CRITICAL"), "REVIEW")
        self.assertEqual(get_triage_label("HIGH"), "REVIEW")
        self.assertEqual(get_triage_label("MEDIUM"), "MONITOR")
        self.assertEqual(get_triage_label("LOW"), "MONITOR")
        self.assertEqual(get_triage_label("UNKNOWN"), "ENRICH")


if __name__ == "__main__":
    unittest.main()
