"""Offline unit tests for webhook signature verification.

The reference vector below was computed with Node's crypto module
(createHmac('sha256', secret).update(f"{timestamp}.{body}").digest('hex'))
and doubles as a cross-language known-answer test: the Python implementation
must produce the exact same signature.
"""

import hashlib
import hmac
import sys
import os
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from convertfly import ConvertFly, sign_webhook, verify_webhook  # noqa: E402

SECRET = "whsec_9f1c2ab34cd56ef7089a1b2c3d4e5f60718293a4"
TIMESTAMP = 1755600000
BODY = (
    '{"event":"job.finished","data":{"job_id":"job_01HZXK9G7Q"},'
    '"created_at":"2026-08-19T10:40:00.000Z"}'
)
# Precomputed with Node crypto (see sdk/js/test/webhook.test.mjs)
EXPECTED_SIG = "v1=1746bb5d98ff36eaae421db89dae74492cc4db0fe064c60d3ba88f5279205599"

INF = float("inf")


class TestWebhookSignature(unittest.TestCase):
    def test_sign_matches_node_crypto_vector(self):
        self.assertEqual(sign_webhook(BODY, SECRET, TIMESTAMP), EXPECTED_SIG)

    def test_sign_agrees_with_live_hmac(self):
        live = "v1=" + hmac.new(
            SECRET.encode(), ("%d.%s" % (TIMESTAMP, BODY)).encode(), hashlib.sha256
        ).hexdigest()
        self.assertEqual(sign_webhook(BODY, SECRET, TIMESTAMP), live)

    def test_verify_accepts_valid_signature(self):
        self.assertTrue(verify_webhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET, INF))

    def test_verify_accepts_bytes_body_and_str_timestamp(self):
        self.assertTrue(
            verify_webhook(BODY.encode("utf-8"), EXPECTED_SIG, str(TIMESTAMP), SECRET, INF)
        )

    def test_verify_accepts_fresh_signature_with_default_tolerance(self):
        import time

        now = int(time.time())
        sig = sign_webhook(BODY, SECRET, now)
        self.assertTrue(verify_webhook(BODY, sig, now, SECRET))

    def test_verify_rejects_tampered_body(self):
        tampered = BODY.replace("job.finished", "job.failed")
        self.assertFalse(verify_webhook(tampered, EXPECTED_SIG, TIMESTAMP, SECRET, INF))

    def test_verify_rejects_wrong_secret(self):
        self.assertFalse(verify_webhook(BODY, EXPECTED_SIG, TIMESTAMP, "whsec_wrong", INF))

    def test_verify_rejects_shifted_timestamp(self):
        self.assertFalse(verify_webhook(BODY, EXPECTED_SIG, TIMESTAMP + 1, SECRET, INF))

    def test_verify_rejects_stale_timestamp_with_default_tolerance(self):
        # TIMESTAMP is fixed in the past, far beyond the 5 minute window
        self.assertFalse(verify_webhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET))

    def test_verify_rejects_malformed_inputs_without_raising(self):
        self.assertFalse(verify_webhook(BODY, "v1=deadbeef", TIMESTAMP, SECRET, INF))
        self.assertFalse(verify_webhook(BODY, "", TIMESTAMP, SECRET, INF))
        self.assertFalse(verify_webhook(BODY, EXPECTED_SIG, "not-a-number", SECRET, INF))

    def test_client_method_delegates(self):
        client = ConvertFly(api_key="cvfly_sk_test")
        self.assertTrue(client.verify_webhook(BODY, EXPECTED_SIG, TIMESTAMP, SECRET, INF))
        self.assertFalse(client.verify_webhook(BODY, "v1=00", TIMESTAMP, SECRET, INF))


if __name__ == "__main__":
    unittest.main()
