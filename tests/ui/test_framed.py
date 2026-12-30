"""NetMap inside another site's page (NETMAP_FRAME_ANCESTORS), at phone width."""
import json
import threading
import urllib.request
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class HostSite:
    """Another site on this machine: same name, other port, so another origin.
    A real server, because the browser keeps a made-up page away from local
    addresses whatever NetMap answers."""

    def __init__(self):
        self.framed = ""
        site = self

        class Page(BaseHTTPRequestHandler):
            def do_GET(self):
                body = (f'<style>body{{margin:0}}iframe{{border:0;width:100vw;height:100vh}}</style>'
                        f'<iframe name="nm" src="{site.framed}/"></iframe>').encode()
                self.send_response(200)
                self.send_header("content-type", "text/html")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def host():
    h = HostSite()
    yield h
    h.http.shutdown()
    h.http.server_close()


def _open(browser, host, server):
    host.framed = server.url
    ctx = browser.new_context(viewport={"width": 375, "height": 700}, has_touch=True)
    pg = ctx.new_page()
    pg.set_default_timeout(8000)
    said = []
    pg.on("console", lambda m: said.append(m.text))
    pg.goto(host.url + "/")
    return ctx, pg, said


def test_sign_in_and_use_inside_a_named_site(browser, make_server, host):
    s = make_server(NETMAP_AUTH="", NETMAP_ADMIN_PASSWORD="first-password-1",
                    NETMAP_API_TOKEN="full-token", NETMAP_FRAME_ANCESTORS=host.url)
    req = urllib.request.Request(
        s.url + "/api/reports", method="POST",
        data=json.dumps({"date": date.today().isoformat(), "html": "<h1>All quiet</h1>"}).encode(),
        headers={"content-type": "application/json", "Authorization": "Bearer full-token"})
    urllib.request.urlopen(req, timeout=10).read()
    ctx, pg, _ = _open(browser, host, s)
    nm = pg.frame_locator("iframe[name=nm]")
    nm.locator("#lUser").fill("admin")
    nm.locator("#lPass").fill("first-password-1")
    nm.locator("#lGo").click()
    nm.locator("#lUser").wait_for(state="detached")
    # The session cookie holds after a reload of the page around it.
    pg.reload()
    nm.locator("#overview .verdict").wait_for()
    frame = pg.frame(name="nm")
    assert frame.evaluate("document.documentElement.scrollWidth <= innerWidth")
    # A report is a frame inside the frame: its own policy has to allow both.
    nm.locator("[data-view='reports']:visible").first.click()
    frame.wait_for_selector("iframe[src*='/api/reports/']")
    report = nm.frame_locator("iframe[src*='/api/reports/']")
    report.locator("h1", has_text="All quiet").wait_for()
    ctx.close()


def test_any_other_site_is_refused(browser, make_server, host):
    s = make_server(NETMAP_FRAME_ANCESTORS="http://127.0.0.1:1")
    ctx, pg, said = _open(browser, host, s)
    pg.wait_for_timeout(1000)
    assert pg.frame_locator("iframe[name=nm]").locator("#overview").count() == 0
    assert any("frame-ancestors" in line for line in said), said
    ctx.close()
