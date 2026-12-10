"""URLHarvest classification and masking (URLs from a file; no archive requests)."""
import json

from urlharvest import _recon as recon
from urlharvest import cli

TOKEN = "ghp_" + "aBcD1234567890aBcD1234567890aBcD1234"
URLS = """https://www.example.test/backup/site-2019.zip
https://www.example.test/api/v1/users?id=5
https://www.example.test/api/v2/users?id=6
https://www.example.test/go?url=https://evil.test/
https://www.example.test/view?page=about.html
https://www.example.test/login?token=%s
https://www.example.test/reset?password=Summer2026Secret!
https://www.example.test/phpmyadmin/index.php
https://www.example.test/img/logo.png
https://other.test/db.sql
""" % TOKEN


def test_classify():
    rows, params, versions = cli.classify([{"url": u} for u in URLS.split()], "example.test")
    cats = {(r["category"], r["url"].split("?")[0]) for r in rows}
    assert ("sensitive file", "https://www.example.test/backup/site-2019.zip") in cats
    assert ("admin / debug", "https://www.example.test/phpmyadmin/index.php") in cats
    assert not any("other.test" in r["url"] or "logo.png" in r["url"] for r in rows)
    assert params["url"]["class"] == "redirect / SSRF" and params["page"]["class"] == "file inclusion / path"
    assert params["id"]["class"] == "object id (IDOR)"
    assert versions == {"/api/": {"v1", "v2"}}
    blob = json.dumps([[{k: v for k, v in r.items() if k != "_raw"} for r in rows], params])   # _raw is only used for --probe
    assert TOKEN not in blob and "Summer2026Secret!" not in blob


def test_run_from_file(tmp_path, monkeypatch):
    called = []
    monkeypatch.setitem(recon.URL_SOURCES, "wayback", lambda *a, **k: called.append(1) or [])
    f = tmp_path / "u.txt"
    f.write_text(URLS)
    out, lst = tmp_path / "o.json", tmp_path / "l.txt"
    assert cli.main(["example.test", "--sources", "none", "--urls", str(f), "-q", "-o", str(out), "--format", "json", "--urls-out", str(lst)]) == 0
    assert not called
    doc = json.loads(out.read_text())
    checks = {x["check"]: x for x in doc["findings"]}
    assert checks["urls-secret"]["severity"] == "high"
    assert "urls-sensitive-file" in checks and "urls-api-versions" in checks and "urls-parameters" in checks
    text = out.read_text() + lst.read_text()
    assert TOKEN not in text and "Summer2026Secret!" not in text
    assert "logo.png" not in lst.read_text()
