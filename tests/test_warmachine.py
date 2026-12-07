import unittest
from warmachine.core.traffic_detector import TrafficAnomalyDetector
from warmachine.core.ebpf_blocker import EBPFThreatBlocker
from warmachine.core.rate_limiter import AdaptiveRateLimiter
from warmachine.core.scorecard import WarmachineScorecard

class TestWarmachine(unittest.TestCase):
    def setUp(self):
        self.detector = TrafficAnomalyDetector()
        self.ebpf = EBPFThreatBlocker()
        self.limiter = AdaptiveRateLimiter(default_capacity=5)

    def test_http2_rapid_reset_detection(self):
        session = {"client_ip": "198.51.100.42", "streams_opened": 1000, "rst_stream_received": 950, "duration_sec": 1.0}
        res = self.detector.inspect_http2_session(session)
        self.assertTrue(res["mitigation_required"])
        self.assertIn("Rapid Reset", res["attack_type"])
        self.assertGreaterEqual(res["threat_score"], 80.0)

    def test_slowloris_detection(self):
        conn = {"client_ip": "203.0.113.88", "bytes_transferred": 50, "duration_sec": 20.0, "headers_complete": False}
        res = self.detector.inspect_connection_timing(conn)
        self.assertTrue(res["mitigation_required"])
        self.assertIn("Slowloris", res["attack_type"])

    def test_ebpf_xdp_rule_injection(self):
        rule = self.ebpf.inject_xdp_drop_rule("198.51.100.42", "HTTP/2 Rapid Reset")
        self.assertEqual(rule["action"], "XDP_DROP")
        self.assertIn("198.51.100.42", self.ebpf.xdp_drop_table)
        self.assertLessEqual(rule["latency_overhead_micros"], 1.0)

    def test_bgp_flowspec_propagation(self):
        route = self.ebpf.push_bgp_flowspec("198.51.100.0/24")
        self.assertEqual(route["action"], "DISCARD")
        self.assertIn("198.51.100.0/24", self.ebpf.bgp_blackhole_routes)

    def test_adaptive_rate_limiter_ja3(self):
        res = self.limiter.evaluate_request("192.0.2.14", "b32309a26951912be7dba376398abc3b")
        self.assertEqual(res["status"], "BLOCKED")
        self.assertIn("malicious TLS", res["reason"])

    def test_compliance_scorecard(self):
        card = WarmachineScorecard.generate_scorecard({"mean_time_to_mitigate_ms": 0.38})
        self.assertEqual(card["architect"], "Mr. Girish Ramesh Kukreja")
        self.assertIn("NIST SP 800-189", card["compliance_mapping"])
        self.assertIn("RBI Cyber Security Framework", card["compliance_mapping"])

if __name__ == "__main__":
    unittest.main()
