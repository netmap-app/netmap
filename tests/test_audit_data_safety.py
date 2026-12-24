"""Data safety, from the December 2026 audit: a failed write must not lock the
database, a backup must restore to what it was, and an import must not touch
an entry the file does not mean."""
import json
import threading

import pytest


@pytest.fixture
def db(make_app):
    make_app()
    from app import db as _db
    _db.init()
    return _db


def _write_elsewhere(db) -> str:
    """A write from another thread, as a web request beside a scan is."""
    out = []

    def go():
        try:
            db.conn().execute("PRAGMA busy_timeout=200")
            db.set_setting("probe", "1")
            out.append("ok")
        except Exception as exc:
            out.append(repr(exc))
    t = threading.Thread(target=go)
    t.start()
    t.join()
    return out[0]


def test_an_entry_deleted_during_a_scan_does_not_fail_the_scan(db):
    gone, kept = (db.create_entry({"name": n})["id"] for n in ("gone", "kept"))
    db.delete_entry(gone)
    assert db.record_sightings("ports", [
        {"entry_id": gone, "fact": "port:80", "value": "open"},
        {"entry_id": kept, "fact": "port:80", "value": "open"}]) == 1
    assert [r["entry_id"] for r in db.all_sightings()] == [kept]
    db.record_observation(gone, True, 1, "tcp:80")     # its check was under way too
    assert db.observations(gone) == []
    assert _write_elsewhere(db) == "ok"


def test_a_failed_write_leaves_the_database_unlocked(db):
    db.create_entry({"name": "a"})
    with pytest.raises(Exception):
        db.conn().execute("INSERT INTO edges (src, dst, type) VALUES (998, 999, 'runs_on')")
    with pytest.raises(Exception):
        db.conn().execute("UPDATE entries SET notes=?", (object(),))
    assert not db.conn().in_transaction
    assert _write_elsewhere(db) == "ok"


def test_a_failed_presence_report_keeps_the_previous_one(db):
    db.record_presence("unifi", [{"ip": "192.0.2.5", "label": "phone"}])
    db.conn().execute("DROP TABLE presence_seen")
    with pytest.raises(Exception):
        db.record_presence("unifi", [{"ip": "192.0.2.6"}])
    assert [r["ip"] for r in db.conn().execute("SELECT ip FROM presence")] == ["192.0.2.5"]


@pytest.mark.parametrize("bad", [{"notes": {"a": 1}}, {"name": ["x"]}, {"name": None},
                                 {"ip": ["192.0.2.1"]}])
def test_a_value_of_the_wrong_type_is_a_400_and_changes_nothing(make_app, bad):
    _, c = make_app(NETMAP_AUTH="off")
    from app import db
    e = c.post("/api/entries", json={"name": "a"}).json()
    assert c.patch(f"/api/entries/{e['id']}", json=bad).status_code == 400
    assert c.post("/api/entries", json={"name": "b", **bad}).status_code == 400
    assert [x["name"] for x in db.list_entries()] == ["a"]
    assert _write_elsewhere(db) == "ok"


def _export(db) -> dict:
    return json.loads(json.dumps({"entries": db.export_rows(), "edges": db.all_edges(),
                                  "host_map": db.host_map()}))


def _house(db) -> dict:
    """Entries whose ids have a gap, and that sort differently from their ids."""
    ids = {n: db.create_entry({"name": n, "category": c})["id"]
           for n, c in (("Zed", "Z"), ("Host", "M"), ("App", "A"), ("Tmp", "A"))}
    db.delete_entry(ids["Zed"])
    db.link(ids["App"], ids["Host"], "runs_on")
    db.set_host_map("VM 1", ids["Host"])
    return _export(db)


def _wired_right(db):
    names = {e["id"]: e["name"] for e in db.list_entries()}
    assert [(names[x["src"]], names[x["dst"]]) for x in db.all_edges()] == [("App", "Host")]
    assert [names[m["entry_id"]] for m in db.host_map().values()] == ["Host"]


def _empty(db):
    for e in db.list_entries():
        db.delete_entry(e["id"])
    db.conn().executescript("DELETE FROM sqlite_sequence; DELETE FROM host_map;")


def test_a_backup_restored_into_an_empty_database_keeps_its_links(db):
    doc = _house(db)
    _empty(db)
    ids: dict = {}
    db.import_entries(doc["entries"], dry_run=False, ids=ids)
    db.import_relations(doc["edges"], doc["host_map"], ids=ids)
    _wired_right(db)


def test_a_relation_is_never_wired_by_an_id_that_means_something_else(db):
    doc = _house(db)
    _empty(db)
    db.import_entries(doc["entries"], dry_run=False)
    db.import_relations(doc["edges"], doc["host_map"])      # names only
    _wired_right(db)


def test_an_import_from_another_database_does_not_overwrite_by_id(db):
    mine = db.create_entry({"name": "Router"})
    db.import_entries([{"id": mine["id"], "name": "Printer",
                        "created_at": "2020-01-01T00:00:00Z"}], dry_run=False)
    assert sorted(e["name"] for e in db.list_entries()) == ["Printer", "Router"]


def test_a_rename_in_the_file_still_finds_its_entry(db):
    e = db.create_entry({"name": "Old"})
    db.import_entries([{**db.get_entry(e["id"]), "name": "New"}], dry_run=False)
    assert [(x["id"], x["name"]) for x in db.list_entries()] == [(e["id"], "New")]


def test_replace_never_deletes_an_entry_the_file_contains(db):
    a = db.create_entry({"name": "a"})["id"]
    for _ in range(2):
        db.create_entry({"name": "twin"})
    db.create_entry({"name": "extra"})
    plan = db.import_entries([{"id": a, "name": "a", "url": "ftp://x"}, {"name": "twin"}],
                             mode="replace")
    assert [d["name"] for d in plan["delete"]] == ["extra"]
    assert plan["counts"]["problems"] == 2


@pytest.mark.parametrize("shape", ["export", "list"])
def test_the_seed_file_takes_an_export(db, tmp_path, shape):
    doc = _house(db)
    _empty(db)
    f = tmp_path / "seed.json"
    f.write_text(json.dumps(doc if shape == "export" else doc["entries"]))
    assert db.seed_if_empty(str(f)) == 3
    if shape == "export":
        _wired_right(db)


def test_a_bad_seed_file_loads_nothing(db, tmp_path):
    f = tmp_path / "seed.json"
    f.write_text(json.dumps({"entries": [{"name": "ok"}, {"host": "no name"}]}))
    with pytest.raises(ValueError):
        db.seed_if_empty(str(f))
    assert db.count() == 0
