"""\"Behind Access" is said only where a source says so. Found in the December
2026 audit: a token that cannot read Access, or an application that covers one
path, both used to read as "all behind Access"."""
import pytest


@pytest.fixture
def scanned(make_app, monkeypatch):
    """scan(apps) -> (exposure, explanation); apps None = the token may not read them."""
    make_app()
    from app import db, explain, overview, sources
    from app.sources import cloudflare as cf
    e = db.create_entry({"name": "Wiki", "kind": "vm", "ip": "10.0.0.5", "ports": "22",
                         "url": "https://wiki.example.org"})["id"]
    sources.create_instance("cloudflare", "", {"token": "t", "account": "a"})

    def scan(apps):
        def result(cfg, path):
            if "access/apps" in path:
                if apps is None:
                    raise RuntimeError("403")
                return [{"domain": d} for d in apps]
            if "configurations" in path:
                return {"config": {"ingress": [{"hostname": "wiki.example.org",
                                                "service": "http://10.0.0.5:80"}]}}
            return [{"id": "t1", "name": "home", "status": "healthy"}]
        monkeypatch.setattr(cf, "_result", result)
        assert sources.scan("cloudflare")["error"] is None
        text = next(s for s in explain.explain(e)["sections"] if s["key"] == "exposure")
        return overview.exposure(), text, {s["fact"]: s["value"] for s in db.sightings_for(e)}
    return scan


def test_protected(scanned):
    x, said, _ = scanned(["wiki.example.org"])
    assert (x["no_access"], x["access_partial"], x["access_unchecked"]) == ([], [], [])
    assert "Every published name is behind" in said["text"] and said["level"] == "ok"


def test_not_checked_is_not_protected_and_not_open(scanned):
    x, said, seen = scanned(None)
    assert x["access_unchecked"] == ["wiki.example.org"] and x["no_access"] == []
    assert "was not checked" in said["text"] and "Every published" not in said["text"]
    assert said["level"] == "note" and "with no Access" not in seen["hostname"]


def test_one_path_is_not_the_whole_name(scanned):
    x, said, _ = scanned(["wiki.example.org/admin"])
    assert x["access_partial"] == ["wiki.example.org"] and x["access_unchecked"] == []
    assert "some paths only" in said["text"] and said["level"] == "warn"


def test_open(scanned):
    x, said, _ = scanned([])
    assert [n["host"] for n in x["no_access"]] == ["wiki.example.org"]
    assert "answers the open internet" in said["text"]
