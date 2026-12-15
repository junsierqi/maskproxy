import tempfile
from pathlib import Path

from django.test import SimpleTestCase, override_settings


class WebsiteTests(SimpleTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "assets").mkdir()
        (self.root / "index.html").write_text("<!doctype html><title>portal-fixture</title>")
        (self.root / "assets/main.js").write_text("// portal-fixture")
        self.override = override_settings(WEB_ROOT=self.root, API_ONLY=False)
        self.override.enable()
        self.addCleanup(self.override.disable)

    def test_direct_spa_routes_and_assets(self):
        for path in [
            "/",
            "/login",
            "/register",
            "/console",
            "/console/devices",
            "/admin",
            "/assets/main.js",
        ]:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"portal-fixture", b"".join(response.streaming_content))
            response.close()
        self.assertEqual(self.client.get("/assets/missing.js").status_code, 404)
        self.assertEqual(self.client.get("/api/v1/missing").status_code, 404)

    @override_settings(API_ONLY=True)
    def test_api_only_does_not_serve_a_website(self):
        self.assertEqual(self.client.get("/").status_code, 404)

    def test_missing_frontend_is_explicit_and_not_blank_success(self):
        (self.root / "index.html").unlink()
        self.assertEqual(self.client.get("/console").status_code, 503)

    def test_path_traversal_does_not_escape_web_root(self):
        self.assertEqual(self.client.get("/assets/../../outside.txt").status_code, 404)

    def test_invalid_host_is_rejected_on_api_and_website(self):
        self.assertEqual(self.client.get("/", HTTP_HOST="unexpected.invalid").status_code, 400)
        self.assertEqual(
            self.client.get("/api/v1/health", HTTP_HOST="unexpected.invalid").status_code, 400
        )
