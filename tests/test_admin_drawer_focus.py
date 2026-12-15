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

FIXTURE_SNAPSHOT = {
    "demo": True,
    "writes": True,
    "nodes": [
        {
            "id": "4",
            "name": "exit-london",
            "givenName": "exit-london",
            "ipAddresses": ["100.64.0.20"],
            "online": True,
            "os": "Linux",
            "version": "1.102.5",
            "user": {"id": "1", "name": "alice", "email": "alice@example.com"},
            "tags": ["tag:exit"],
            "approvedRoutes": ["0.0.0.0/0", "::/0", "10.20.0.0/16"],
            "availableRoutes": [
                "0.0.0.0/0",
                "::/0",
                "10.20.0.0/16",
                "10.30.0.0/16",
                "10.40.0.0/16",
                "10.50.0.0/16",
            ],
        },
        {
            "id": "2",
            "name": "workstation-1",
            "givenName": "workstation-1",
            "ipAddresses": ["100.64.0.12"],
            "online": True,
            "os": "macOS",
            "version": "1.102.5",
            "user": {"id": "1", "name": "alice", "email": "alice@example.com"},
            "tags": [],
            "approvedRoutes": [],
            "availableRoutes": [],
        },
    ],
    "users": [
        {"id": "1", "name": "alice", "email": "alice@example.com"},
    ],
    "settings": {"deviceDomain": "demo.mesh.example.com"},
}


class _AdminFixtureHandler(SimpleHTTPRequestHandler):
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
class AdminDrawerFocusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        handler = partial(_AdminFixtureHandler, directory=str(WEB_DIR))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(headless=True)

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()

    def _active_overlap_info(self, page):
        return page.evaluate(
            """() => {
                const drawer = document.querySelector("#drawer");
                const footer = drawer.querySelector(".drawer-footer");
                const active = document.activeElement;
                const activeRect = active.getBoundingClientRect();
                const footerRect = footer ? footer.getBoundingClientRect() : null;
                const inFooter = Boolean(footer && footer.contains(active));
                let overlapPx = 0;
                if (footerRect && !inFooter) {
                    const top = Math.max(activeRect.top, footerRect.top);
                    const bottom = Math.min(activeRect.bottom, footerRect.bottom);
                    overlapPx = Math.max(0, bottom - top);
                }
                return {
                    tag: active.tagName,
                    type: active.getAttribute("type") || "",
                    ariaLabel: active.getAttribute("aria-label") || "",
                    text: (active.textContent || "").trim(),
                    inFooter,
                    overlapPx,
                    activeBottom: activeRect.bottom,
                    footerTop: footerRect ? footerRect.top : null,
                    hasFooterClass: drawer.classList.contains("has-footer"),
                    footerHeightVar: drawer.style.getPropertyValue("--drawer-footer-height"),
                };
            }"""
        )

    def test_keyboard_tab_keeps_drawer_controls_unobscured_across_viewports(self):
        for width, height in ((1280, 600), (1280, 720)):
            with self.subTest(viewport=f"{width}x{height}"):
                context = self.browser.new_context(
                    viewport={"width": width, "height": height}
                )
                page = context.new_page()
                try:
                    page.goto(f"http://127.0.0.1:{self.port}/#machines", wait_until="networkidle")
                    page.get_by_role("button", name="exit-london").click()
                    drawer = page.locator("#drawer")
                    drawer.wait_for(state="visible")

                    checked_routes = set()
                    seen_footer_button = False
                    for _ in range(30):
                        info = self._active_overlap_info(page)
                        self.assertTrue(info["hasFooterClass"])
                        self.assertTrue(info["footerHeightVar"].endswith("px"))
                        if not info["inFooter"]:
                            self.assertEqual(
                                info["overlapPx"],
                                0,
                                f"Focused control {info} overlapped .drawer-footer at {width}x{height}",
                            )
                            self.assertLessEqual(
                                info["activeBottom"],
                                info["footerTop"],
                                f"Focused control {info} extends below .drawer-footer top at {width}x{height}",
                            )
                        else:
                            seen_footer_button = True
                        if info["ariaLabel"].startswith("Approve subnet route "):
                            checked_routes.add(info["ariaLabel"])
                        page.keyboard.press("Tab")
                        if seen_footer_button and info["text"] == "Save route settings":
                            break

                    self.assertEqual(
                        checked_routes,
                        {
                            "Approve subnet route 10.20.0.0/16",
                            "Approve subnet route 10.30.0.0/16",
                            "Approve subnet route 10.40.0.0/16",
                            "Approve subnet route 10.50.0.0/16",
                        },
                    )

                    # Shift+Tab back up through the drawer and verify 0% overlap in reverse too.
                    reverse_checked = set()
                    for _ in range(30):
                        page.keyboard.press("Shift+Tab")
                        info = self._active_overlap_info(page)
                        if not info["inFooter"]:
                            self.assertEqual(
                                info["overlapPx"],
                                0,
                                f"Reverse-focused control {info} overlapped .drawer-footer at {width}x{height}",
                            )
                            self.assertLessEqual(
                                info["activeBottom"],
                                info["footerTop"],
                                f"Reverse-focused control {info} extends below .drawer-footer top at {width}x{height}",
                            )
                        if info["ariaLabel"].startswith("Approve subnet route "):
                            reverse_checked.add(info["ariaLabel"])
                        if info["ariaLabel"] == "Close device details":
                            break
                    self.assertEqual(reverse_checked, checked_routes)

                    # Close drawer and confirm cleanup of class and CSS custom property.
                    page.keyboard.press("Escape")
                    drawer.wait_for(state="hidden")
                    page.wait_for_function(
                        "() => !document.querySelector('#drawer').classList.contains('has-footer')",
                        timeout=2000,
                    )
                    cleanup = page.evaluate(
                        """() => {
                            const d = document.querySelector("#drawer");
                            return {
                                open: d.open,
                                hasFooter: d.classList.contains("has-footer"),
                                varVal: d.style.getPropertyValue("--drawer-footer-height"),
                            };
                        }"""
                    )
                    self.assertFalse(cleanup["open"])
                    self.assertFalse(cleanup["hasFooter"])
                    self.assertEqual(cleanup["varVal"], "")
                finally:
                    context.close()

    def test_programmatic_route_focus_and_footerless_drawer(self):
        context = self.browser.new_context(viewport={"width": 1280, "height": 600})
        page = context.new_page()
        try:
            page.goto(f"http://127.0.0.1:{self.port}/#machines", wait_until="networkidle")
            page.locator('summary[aria-label="Actions for exit-london"]').click()
            page.get_by_role("button", name="Edit route settings").click()
            page.locator("#drawer").wait_for(state="visible")

            info = self._active_overlap_info(page)
            self.assertTrue(info["hasFooterClass"])
            self.assertFalse(info["inFooter"])
            self.assertEqual(info["overlapPx"], 0)
            self.assertLessEqual(info["activeBottom"], info["footerTop"])

            # Open a device without routes (no .drawer-footer).
            page.keyboard.press("Escape")
            page.get_by_role("button", name="workstation-1").click()
            page.locator("#drawer").wait_for(state="visible")
            no_footer = page.evaluate(
                """() => {
                    const d = document.querySelector("#drawer");
                    return {
                        hasFooter: d.classList.contains("has-footer"),
                        varVal: d.style.getPropertyValue("--drawer-footer-height"),
                    };
                }"""
            )
            self.assertFalse(no_footer["hasFooter"])
            self.assertEqual(no_footer["varVal"], "")
        finally:
            context.close()


if __name__ == "__main__":
    unittest.main()
