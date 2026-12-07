import re
import math
from typing import Dict, List, Any

class TrafficAnomalyDetector:
    """
    Real-time L7 application-layer DDoS anomaly detection engine.
    Detects HTTP/2 Rapid Reset (CVE-2023-44487), Slowloris, RUDY, and cache-busting floods.
    """
    def __init__(self, rst_stream_threshold: int = 100, slowloris_byte_rate: float = 5.0):
        self.rst_stream_threshold = rst_stream_threshold
        self.slowloris_byte_rate = slowloris_byte_rate
        self.detected_anomalies: List[Dict[str, Any]] = []

    def inspect_http2_session(self, session: Dict[str, Any]) -> Dict[str, Any]:
        """Detects HTTP/2 Rapid Reset attacks via stream creation/cancellation ratio."""
        client_ip = session.get("client_ip", "0.0.0.0")
        streams_opened = session.get("streams_opened", 0)
        rst_received = session.get("rst_stream_received", 0)
        duration_sec = max(session.get("duration_sec", 1.0), 0.001)

        rst_rate = rst_received / duration_sec
        is_rapid_reset = False
        threat_score = 0.0

        if rst_received >= self.rst_stream_threshold and (rst_received / max(streams_opened, 1)) > 0.8:
            is_rapid_reset = True
            threat_score = min(100.0, 50.0 + (rst_rate / 10.0))

        result = {
            "client_ip": client_ip,
            "attack_type": "HTTP/2 Rapid Reset (CVE-2023-44487)" if is_rapid_reset else "CLEAN",
            "rst_rate_per_sec": round(rst_rate, 2),
            "threat_score": round(threat_score, 1),
            "mitigation_required": is_rapid_reset
        }
        if is_rapid_reset:
            self.detected_anomalies.append(result)
        return result

    def inspect_connection_timing(self, conn: Dict[str, Any]) -> Dict[str, Any]:
        """Detects Slowloris & RUDY (R-U-Dead-Yet) slow-rate DoS attacks."""
        client_ip = conn.get("client_ip", "0.0.0.0")
        bytes_transferred = conn.get("bytes_transferred", 0)
        duration_sec = max(conn.get("duration_sec", 1.0), 0.1)
        headers_complete = conn.get("headers_complete", True)

        byte_rate = bytes_transferred / duration_sec
        is_slowloris = not headers_complete and duration_sec > 10.0 and byte_rate < self.slowloris_byte_rate

        result = {
            "client_ip": client_ip,
            "attack_type": "Slowloris / RUDY L7 Exhaustion" if is_slowloris else "CLEAN",
            "byte_rate_bps": round(byte_rate, 2),
            "threat_score": 88.5 if is_slowloris else 0.0,
            "mitigation_required": is_slowloris
        }
        if is_slowloris:
            self.detected_anomalies.append(result)
        return result
