"""The UniFi source against both kinds of controller: the standalone Network
application (POST /api/login, paths as they are) and UniFi OS - a console or
the self-hosted UniFi OS Server (POST /api/auth/login, a CSRF token, paths
under /proxy/network). Both are local fakes; nothing leaves the machine."""
import http.server
import json
import threading

import pytest

DEVICES = [{"mac": "aa:bb:cc:00:00:01", "name": "Switch", "ip": "10.0.0.2", "model": "USW",
            "adopted": True, "state": 1, "version": "7.0"}]


class Controller(http.server.BaseHTTPRequestHandler):
    unifi_os = False
    devices: list = DEVICES
    clients: list = []
    seen: list = []
    csrf_seen: list = []

    def _send(self, code, body=None, headers=()):
        data = json.dumps(body if body is not None else {}).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        want = "TOKEN=t1" if Controller.unifi_os else "unifises=s1"
        return want in (self.headers.get("cookie") or "")

    def do_GET(self):
        Controller.seen.append(("GET", self.path))
        pre = "/proxy/network" if Controller.unifi_os else ""
        if self.path == "/api/auth/login":
            return self._send(405 if Controller.unifi_os else 404)
        if self.path.startswith(pre + "/api/s/default/stat/"):
            if not self._authed():
                return self._send(401)
            Controller.csrf_seen.append(self.headers.get("x-csrf-token"))
            data = Controller.devices if self.path.endswith("/device") else Controller.clients
            return self._send(200, {"meta": {"rc": "ok"}, "data": data})
        return self._send(404)

    def do_POST(self):
        Controller.seen.append(("POST", self.path))
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        ok = body == {"username": "netmap", "password": "pw"}
        if Controller.unifi_os and self.path == "/api/auth/login":
            if not ok:
                return self._send(401)
            return self._send(200, {"username": "netmap"}, [
                ("set-cookie", "TOKEN=t1; Path=/; HttpOnly"), ("x-csrf-token", "csrf-1")])
        if not Controller.unifi_os and self.path == "/api/login":
            if not ok:
                return self._send(400, {"meta": {"rc": "error", "msg": "api.err.Invalid"}})
            return self._send(200, {"meta": {"rc": "ok"}}, [("set-cookie", "unifises=s1; Path=/")])
        return self._send(404)

    def log_message(self, *a):
        pass


@pytest.fixture
def ctl(make_app):
    make_app()
    from app.sources import unifi
    Controller.seen, Controller.csrf_seen = [], []
    Controller.devices, Controller.clients = DEVICES, []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Controller)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield unifi, f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def cfg(url, **kw):
    return {"url": url, "user": "netmap", "password": "pw", "site": "default",
            "verify_ssl": True, "timeout": 3, "weak_dbm": 0,
            "_id": "unifi", "_key": "unifi", **kw}


@pytest.mark.parametrize("unifi_os", [False, True], ids=["standalone", "unifi-os"])
def test_both_controller_kinds_sign_in_and_scan(ctl, unifi_os):
    unifi, url = ctl
    Controller.unifi_os = unifi_os
    c = cfg(url)
    assert unifi.test(c) == {"ok": True, "error": None}
    out = unifi.scan(c)
    assert out["error"] is None and out["counts"]["devices"] == 1
    pre = "/proxy/network" if unifi_os else ""
    login = "/api/auth/login" if unifi_os else "/api/login"
    assert ("POST", login) in Controller.seen
    assert ("GET", pre + "/api/s/default/stat/sta") in Controller.seen
    # One sign-in for the whole scan, and the only POST is the sign-in.
    assert [s for s in Controller.seen if s[0] == "POST"] == [("POST", login)]
    assert set(Controller.csrf_seen) == ({"csrf-1"} if unifi_os else {None})


@pytest.mark.parametrize("unifi_os", [False, True], ids=["standalone", "unifi-os"])
def test_wrong_password_says_so(ctl, unifi_os):
    unifi, url = ctl
    Controller.unifi_os = unifi_os
    r = unifi.test(cfg(url, password="nope"))
    assert not r["ok"] and "check the credentials" in r["error"]


def test_an_expired_session_signs_in_again(ctl):
    unifi, url = ctl
    Controller.unifi_os = True
    c = cfg(url)
    unifi.test(c)
    # The console dropped the session: the next read gets 401 once, signs in
    # again, and succeeds.
    for h in c["_state"]["session"]["opener"].handlers:
        if hasattr(h, "cookiejar"):
            h.cookiejar.clear()
    assert unifi.test(c) == {"ok": True, "error": None}
    assert [s for s in Controller.seen if s[0] == "POST"] == [("POST", "/api/auth/login")] * 2


ROUTER, CORE, EDGE, NAS = (f"aa:bb:cc:00:00:{n}" for n in ("10", "11", "12", "13"))


@pytest.mark.parametrize("flagged", [True, False], ids=["port-flagged", "port-not-flagged"])
def test_a_router_seen_through_a_switch_uplink_is_not_plugged_in_there(ctl, monkeypatch, flagged):
    """router - core switch - edge switch: the controller lists the router's
    MAC on the edge switch's uplink port. No finding, and no edge."""
    unifi, url = ctl
    from app import db, links
    Controller.unifi_os = False
    base = {"model": "USW", "adopted": True, "state": 1}
    Controller.devices = [
        {**base, "mac": CORE, "name": "Core", "ip": "10.0.0.2",
         "uplink": {"uplink_mac": ROUTER},
         "port_table": [{"port_idx": 10, "up": True, "is_uplink": True}]},
        {**base, "mac": EDGE, "name": "Edge", "ip": "10.0.0.3",
         "uplink": {"uplink_mac": CORE, "uplink_remote_port": 8},
         "port_table": [{"port_idx": 9, "up": True, "is_uplink": flagged}]}]
    Controller.clients = [
        {"mac": ROUTER, "is_wired": True, "sw_mac": EDGE, "sw_port": 9},
        {"mac": NAS, "is_wired": True, "sw_mac": EDGE, "sw_port": 2}]
    ids = {n: db.create_entry({"name": n, "mac": m, "kind": "hardware"})["id"]
           for n, m in (("Router", ROUTER), ("Core", CORE), ("Edge", EDGE), ("NAS", NAS))}
    c = cfg(url)
    # The NAS is on an ordinary port, so it is still reported and still placed.
    unplaced = [f["key"] for f in unifi.scan(c)["findings"] if f["type"] == "client-unplaced"]
    assert unplaced == [f"unifi:client:{NAS}"]

    class Bound:
        mod, cfg = unifi, c
    monkeypatch.setattr(links, "by_role", lambda role: [Bound] if role == "layer2" else [])
    got = {(e["src"], e["dst"]) for e in links.plan()["edges"] if e["type"] == "connects_to"}
    assert got == {(ids["Core"], ids["Router"]), (ids["Edge"], ids["Core"]),
                   (ids["NAS"], ids["Edge"])}
