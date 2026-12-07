import time
from typing import Dict, Any

class AdaptiveRateLimiter:
    """
    Dynamic token bucket rate limiter with JA3/JA4 TLS fingerprint-aware bot challenge escalation.
    """
    def __init__(self, default_capacity: int = 60, refill_rate: float = 1.0):
        self.default_capacity = default_capacity
        self.refill_rate = refill_rate
        self.buckets: Dict[str, Dict[str, Any]] = {}
        self.known_malicious_ja3 = {
            "b32309a26951912be7dba376398abc3b": "Go-http-client botnet",
            "c12741d44eb3f6280b33534b46c650ab": "Mirai / Meris L7 Flood"
        }

    def evaluate_request(self, client_ip: str, ja3_hash: str = "") -> Dict[str, Any]:
        now = time.time()
        bucket = self.buckets.get(client_ip, {"tokens": float(self.default_capacity), "last_update": now})

        elapsed = now - bucket["last_update"]
        bucket["tokens"] = min(float(self.default_capacity), bucket["tokens"] + (elapsed * self.refill_rate))
        bucket["last_update"] = now

        # Check JA3 Bot Signature
        if ja3_hash in self.known_malicious_ja3:
            return {
                "client_ip": client_ip,
                "status": "BLOCKED",
                "challenge": "CAPTCHA_POW",
                "reason": f"Known malicious TLS fingerprint: {self.known_malicious_ja3[ja3_hash]}"
            }

        if bucket["tokens"] >= 1.0:
            bucket["tokens"] -= 1.0
            self.buckets[client_ip] = bucket
            return {"client_ip": client_ip, "status": "ALLOWED", "remaining_tokens": round(bucket["tokens"], 1)}
        else:
            self.buckets[client_ip] = bucket
            return {"client_ip": client_ip, "status": "THROTTLED", "retry_after_sec": 1.0}
