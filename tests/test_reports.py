"""Daily reports: uploaded with the API token, listed by date, served
sandboxed, pruned past NETMAP_REPORTS_KEEP_DAYS. See app/reports.py."""
from datetime import date, timedelta

TOKEN = {"Authorization": "Bearer full-token"}


def _report(day, **kw):
    return {"date": day, "html": f"<h1>Report {day}</h1>", **kw}


def test_upload_list_and_view(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token")
    today = date.today().isoformat()
    r = c.post("/api/reports", json=_report(today, title="Homelab daily", status="warn",
                                            summary="2 findings"), headers=TOKEN)
    assert r.status_code == 201, r.text
    assert r.json()["date"] == today and r.json()["status"] == "warn"
    lst = c.get("/api/reports", headers=TOKEN).json()
    assert lst["keep_days"] == 60
    assert [x["date"] for x in lst["reports"]] == [today]
    assert "html" not in lst["reports"][0]                # the list carries no bodies
    v = c.get(f"/api/reports/{today}/html", headers=TOKEN)
    assert v.status_code == 200 and f"Report {today}" in v.text
    csp = v.headers["content-security-policy"]
    assert csp.startswith("sandbox") and "script-src" not in csp and "default-src 'none'" in csp
    assert "frame-ancestors 'self'" in csp and v.headers["x-frame-options"] == "SAMEORIGIN"


def test_a_named_framing_site_can_also_show_reports(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token",
                    NETMAP_FRAME_ANCESTORS="https://agent.example.org")
    today = date.today().isoformat()
    c.post("/api/reports", json=_report(today), headers=TOKEN)
    v = c.get(f"/api/reports/{today}/html", headers=TOKEN)
    csp = v.headers["content-security-policy"]
    assert csp.startswith("sandbox;") and csp.endswith("frame-ancestors 'self' https://agent.example.org")
    assert "x-frame-options" not in v.headers


def test_same_date_replaces_and_list_is_newest_first(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token")
    d1, d2 = (date.today() - timedelta(days=1)).isoformat(), date.today().isoformat()
    for d in (d1, d2, d2):
        assert c.post("/api/reports", json=_report(d, summary=d), headers=TOKEN).status_code == 201
    c.post("/api/reports", json={"date": d2, "html": "<p>second</p>"}, headers=TOKEN)
    assert [x["date"] for x in c.get("/api/reports", headers=TOKEN).json()["reports"]] == [d2, d1]
    assert "second" in c.get(f"/api/reports/{d2}/html", headers=TOKEN).text


def test_old_reports_are_pruned(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token", NETMAP_REPORTS_KEEP_DAYS="3")
    today = date.today()
    for n in (0, 2, 3, 10):
        c.post("/api/reports", json=_report((today - timedelta(days=n)).isoformat()), headers=TOKEN)
    kept = [x["date"] for x in c.get("/api/reports", headers=TOKEN).json()["reports"]]
    assert kept == [today.isoformat(), (today - timedelta(days=2)).isoformat()]


def test_bad_uploads_are_refused(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token")
    for body in ({"html": "<p>x</p>"}, {"date": "2026-02-30", "html": "x"},
                 {"date": "19.12.2026", "html": "x"}, {"date": "2026-12-19"},
                 {"date": "2026-12-19", "html": "x", "status": "fine"},
                 {"date": "2026-12-19", "html": "x" * (2 * 1024 * 1024 + 1)}):
        assert c.post("/api/reports", json=body, headers=TOKEN).status_code == 400, body
    assert c.get("/api/reports/2026-12-19/html", headers=TOKEN).status_code == 404


def test_upload_needs_the_api_token(make_app):
    _, c = make_app(NETMAP_API_TOKEN="full-token", NETMAP_ADMIN_PASSWORD="start-pass-123")
    from app import accounts
    accounts.bootstrap()
    body = _report(date.today().isoformat())
    assert c.post("/api/reports", json=body).status_code == 401
    assert c.post("/api/reports", json=body,
                  headers={"Authorization": "Bearer wrong"}).status_code == 401
    # A signed-in browser can read reports but not upload one.
    assert c.post("/api/auth/login", json={"username": "admin",
                                           "password": "start-pass-123"}).status_code == 200
    assert c.get("/api/reports").status_code == 200
    assert c.post("/api/reports", json=body).status_code == 403
