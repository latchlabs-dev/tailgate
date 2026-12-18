from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import unittest

try:
    from playwright.sync_api import sync_playwright
except ImportError:
    sync_playwright = None

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "components/admin/web"

FIXTURE_SESSION = {
    "authenticated": True,
    "demo": True,
    "authMode": "demo",
    "csrf": "test-csrf",
}

FIXTURE_WORKFLOW = {
    "revision": 3,
    "inventory": "inv-1",
    "writes": True,
    "blocked": False,
    "writes_paused": False,
    "devices": [
        {
            "id": "1",
            "name": "laptop-maya",
            "email": "maya@example.com",
            "eligible": True,
            "approved": True,
        },
        {
            "id": "2",
            "name": "workstation-leo",
            "email": "leo@example.com",
            "eligible": True,
            "approved": True,
        },
        {
            "id": "3",
            "name": "db-prod-01",
            "email": "ops@example.com",
            "eligible": True,
            "approved": True,
        },
    ],
    "plan": {
        "device_ids": ["1", "2", "3"],
        "teams": [
            {"name": "developers", "device_ids": ["1"]},
            {"name": "ops", "device_ids": ["2"]},
        ],
        "grants": [
            {
                "team": "developers",
                "destination_ids": ["3"],
                "ports": ["tcp:443", "tcp:22"],
            },
            {
                "team": "ops",
                "destination_ids": ["3"],
                "ports": ["tcp:5432"],
            },
        ],
    },
    "last_plan": {
        "device_ids": ["1", "2", "3"],
        "teams": [{"name": "developers", "device_ids": ["1"]}],
        "grants": [
            {
                "team": "developers",
                "destination_ids": ["3"],
                "ports": ["tcp:443"],
            }
        ],
    },
    "proposals": [],
    "audit": [],
}

FIXTURE_SNAPSHOT = {
    "demo": True,
    "writes": True,
    "nodes": [
        {
            "id": "1",
            "name": "laptop-maya",
            "givenName": "laptop-maya",
            "ipAddresses": ["100.64.0.10"],
            "online": True,
            "os": "macOS",
            "version": "1.102.5",
            "user": {"id": "1", "name": "maya", "email": "maya@example.com"},
            "tags": ["tag:tailgate-1"],
            "approvedRoutes": [],
            "availableRoutes": [],
        },
        {
            "id": "2",
            "name": "workstation-leo",
            "givenName": "workstation-leo",
            "ipAddresses": ["100.64.0.11"],
            "online": True,
            "os": "Linux",
            "version": "1.102.5",
            "user": {"id": "2", "name": "leo", "email": "leo@example.com"},
            "tags": ["tag:tailgate-2"],
            "approvedRoutes": [],
            "availableRoutes": [],
        },
        {
            "id": "3",
            "name": "db-prod-01",
            "givenName": "db-prod-01",
            "ipAddresses": ["100.64.0.12"],
            "online": True,
            "os": "Linux",
            "version": "1.102.5",
            "user": {"id": "3", "name": "ops", "email": "ops@example.com"},
            "tags": ["tag:tailgate-3"],
            "approvedRoutes": [],
            "availableRoutes": [],
        },
    ],
    "users": [
        {"id": "1", "name": "maya", "email": "maya@example.com"},
        {"id": "2", "name": "leo", "email": "leo@example.com"},
        {"id": "3", "name": "ops", "email": "ops@example.com"},
    ],
    "settings": {"deviceDomain": "demo.mesh.example.com"},
    "workflow": FIXTURE_WORKFLOW,
}


class _PlanEditorFixtureHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/session":
            self._send_json(FIXTURE_SESSION)
            return
        if self.path == "/api/snapshot":
            self._send_json(FIXTURE_SNAPSHOT)
            return
        super().do_GET()

    def _send_json(self, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


@unittest.skipIf(sync_playwright is None, "playwright is not installed")
class AdminPlanEditorFocusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        handler = partial(_PlanEditorFixtureHandler, directory=str(WEB_DIR))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(
            headless=True, args=["--no-sandbox"]
        )

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def _active_info(self, page):
        return page.evaluate(
            """() => {
                const a = document.activeElement;
                return {
                    tag: a ? a.tagName : "",
                    id: a ? a.id : "",
                    type: a ? (a.getAttribute("type") || "") : "",
                    value: a && "value" in a ? a.value : "",
                    checked: a && "checked" in a ? a.checked : null,
                    focusKey: a ? (a.getAttribute("data-focus-key") || "") : "",
                    planTab: a ? (a.getAttribute("data-plan-tab") || "") : "",
                    ariaLabel: a ? (a.getAttribute("aria-label") || "") : "",
                    className: a ? a.className : "",
                };
            }"""
        )

    def test_plan_editor_keyboard_focus_preservation(self):
        context = self.browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()
        try:
            page.goto(
                f"http://127.0.0.1:{self.port}/#access", wait_until="networkidle"
            )
            page.locator('[data-focus-key="access-propose-changes"]').click()
            modal = page.locator("#modal")
            modal.wait_for(state="visible")

            # 1. Devices tab: Space toggles checkbox without destroying or moving focus.
            dev1 = modal.locator('.plan-tab-panel input[type="checkbox"][value="1"]')
            dev1.focus()
            page.keyboard.press("Space")
            info = self._active_info(page)
            self.assertEqual(info["tag"], "INPUT")
            self.assertEqual(info["type"], "checkbox")
            self.assertEqual(info["value"], "1")
            self.assertFalse(info["checked"])
            self.assertTrue(modal.locator(".plan-tab-panel .notice-warning").is_visible())

            # Toggle back on with Space; focus remains on same checkbox and warning hides.
            page.keyboard.press("Space")
            info = self._active_info(page)
            self.assertEqual(info["value"], "1")
            self.assertTrue(info["checked"])
            self.assertEqual(modal.locator(".plan-tab-panel .notice-warning").count(), 0)

            # 2. Load last approved plan keeps focus on itself.
            load_last = modal.locator('[data-focus-key="plan-load-last"]')
            load_last.focus()
            page.keyboard.press("Enter")
            info = self._active_info(page)
            self.assertEqual(info["focusKey"], "plan-load-last")

            # 3. Teams tab: + Add team -> plan-team-name, Cancel -> plan-team-add, Edit -> plan-team-name, Save -> plan-team-edit:0.
            teams_tab = modal.locator('button[data-plan-tab="teams"]')
            teams_tab.focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["planTab"], "teams")

            modal.locator('[data-focus-key="plan-team-add"]').focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-name")

            modal.locator(".plan-card-actions button", has_text="Cancel").focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-add")

            modal.locator('[data-focus-key="plan-team-edit:0"]').focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-name")

            modal.locator(".plan-card-actions button", has_text="Save team").focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-edit:0")

            # Add a second team so we can test deleting a row moves focus to remaining Edit button.
            modal.locator('[data-focus-key="plan-team-add"]').focus()
            page.keyboard.press("Enter")
            page.keyboard.type("ops")
            modal.locator('.plan-member-fieldset input[type="checkbox"][value="2"]').check()
            modal.locator(".plan-card-actions button", has_text="Save team").focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-edit:1")

            modal.locator(".plan-item-row").nth(1).locator("button", has_text="Delete").focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-team-edit:0")

            # 4. Grants tab: Edit -> plan-grant-team, remove port chips -> adjacent chip then portInput, Cancel -> plan-grant-edit:0.
            grants_tab = modal.locator('button[data-plan-tab="grants"]')
            grants_tab.focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["planTab"], "grants")

            modal.locator('[data-focus-key="plan-grant-edit:0"]').focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-grant-team")

            # Add a second port so we can verify adjacent-chip focus then portInput fallback.
            port_input = modal.locator("#plan-allowed-ports")
            port_input.fill("tcp:5432")
            port_input.press("Enter")

            modal.locator(".chip-remove").first.focus()
            page.keyboard.press("Enter")
            info = self._active_info(page)
            self.assertEqual(info["className"], "chip-remove")
            self.assertEqual(info["ariaLabel"], "Remove port tcp:5432")

            page.keyboard.press("Enter")
            info = self._active_info(page)
            self.assertEqual(info["id"], "plan-allowed-ports")

            modal.locator(".plan-card-actions button", has_text="Cancel").focus()
            page.keyboard.press("Enter")
            self.assertEqual(self._active_info(page)["focusKey"], "plan-grant-edit:0")

            # 5. Advanced JSON draft typing never steals focus, and deleting last grant with no teams falls back to Grants tab.
            modal.locator(".plan-advanced-json summary").click()
            draft = modal.locator("#plan-draft")
            draft.focus()
            draft.fill(
                json.dumps(
                    {
                        "device_ids": ["1", "3"],
                        "teams": [],
                        "grants": [
                            {
                                "team": "orphan",
                                "destination_ids": ["3"],
                                "ports": ["tcp:443"],
                            }
                        ],
                    },
                    indent=2,
                )
            )
            self.assertEqual(self._active_info(page)["id"], "plan-draft")

            modal.locator(".plan-item-row button", has_text="Delete").focus()
            page.keyboard.press("Enter")
            self.assertTrue(modal.locator('[data-focus-key="plan-grant-add"]').is_disabled())
            self.assertEqual(self._active_info(page)["planTab"], "grants")
        finally:
            context.close()


if __name__ == "__main__":
    unittest.main()
