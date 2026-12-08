"""Static web console: export + HTML build from a (SYNTHETIC) database."""
from __future__ import annotations

import json
import re

import pytest

pytestmark = pytest.mark.opa


def test_build_site_embeds_stored_records(opa, tmp_path):
    from dashboard.export import build_site
    from evaluation.demo import build_demo
    db = tmp_path / "demo.sqlite3"
    build_demo(db)
    out = build_site(db, tmp_path / "site" / "index.html")
    html = out.read_text()
    assert (tmp_path / "site" / ".nojekyll").exists()
    m = re.search(r"const D=(\{.*?\});\n", html, re.S)
    assert m, "data blob not embedded"
    data = json.loads(m.group(1).replace("<\\/", "</"))
    ids = {a["id"] for a in data["assets"]}
    assert "syn-timeline" in ids and len(ids) == 7
    tl = next(a for a in data["assets"] if a["id"] == "syn-timeline")
    assert [c["id"] for c in tl["checks"]][:2] == ["SSH-001", "SSH-002"]
    assert all(a["origin"] == "SYNTHETIC" for a in data["assets"])
    assert data["meta"]["title"].startswith("Continuous Compliance Monitoring")
    assert "</script" not in m.group(1)


def test_build_site_empty_database(tmp_path):
    from dashboard.export import build_site
    from storage.database import Database
    db = Database(tmp_path / "e.sqlite3")
    db.init_schema()
    db.close()
    html = build_site(tmp_path / "e.sqlite3", tmp_path / "index.html").read_text()
    assert '"assets":[]' in html
