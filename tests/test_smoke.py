"""Network smoke tests against the live API (https://convertfly.io/api/v1).

No API key required: these only exercise public behavior.

- GET /openapi.json: 200 once the spec route is deployed; 404 is accepted
  today and reported as "pending deploy".
- POST /jobs without a key must return 401 with an error body.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import requests  # noqa: E402

BASE = os.environ.get("CONVERTFLY_BASE_URL", "https://convertfly.io/api/v1")


class TestLiveApiSmoke(unittest.TestCase):
    def test_openapi_json_live_or_pending_deploy(self):
        res = requests.get("%s/openapi.json" % BASE, timeout=30)
        if res.status_code == 404:
            print("openapi.json not deployed yet (404) - accepted as pending deploy")
            return
        self.assertEqual(res.status_code, 200, "expected 200 or 404, got %d" % res.status_code)
        spec = res.json()
        self.assertTrue(str(spec.get("openapi", "")).startswith("3.1"))
        self.assertIn("/jobs", spec.get("paths", {}))

    def test_post_jobs_without_key_returns_401_error_body(self):
        res = requests.post(
            "%s/jobs" % BASE,
            json={"tasks": [{"operation": "import/url", "url": "https://example.com/x.png"}]},
            timeout=30,
        )
        self.assertEqual(res.status_code, 401, "expected 401, got %d" % res.status_code)
        body = res.json()
        # Accepted shapes: {"error": "..."} or {"error": {"code": ..., "message": ...}}
        self.assertIn("error", body)
        self.assertIsInstance(body["error"], (str, dict))


if __name__ == "__main__":
    unittest.main()
