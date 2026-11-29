"""
tests/test_webapp.py
Tests for the advanced web backend: auth/RBAC, hash-chained custody (including
tamper detection), evidence versioning/diff, ATT&CK detections, IOC matching,
exports and the background collection job.

Run: python -m pytest tests/test_webapp.py -v
"""

import os
import sqlite3
import sys
import tempfile
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "webapp", "backend"))

_tmp = tempfile.mkdtemp()
os.environ["DFT_DB"] = os.path.join(_tmp, "test.db")
os.environ["DFT_SECRET"] = "test-secret"
os.environ["DFT_ADMIN_PASSWORD"] = "correct-horse-battery"

from fastapi.testclient import TestClient  # noqa: E402

import app as appmod  # noqa: E402
import database as db  # noqa: E402
import intel  # noqa: E402
import security  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(appmod.app) as c:
        yield c


@pytest.fixture(scope="module")
def auth(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": "correct-horse-battery"})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


@pytest.fixture(scope="module")
def demo_case(client, auth):
    r = client.post("/api/cases/demo", headers=auth)
    assert r.status_code == 200
    return r.json()["id"]


# --- security ---------------------------------------------------------------

def test_password_hash_roundtrip():
    h = security.hash_password("s3cret-pass")
    assert security.verify_password("s3cret-pass", h)
    assert not security.verify_password("wrong", h)


def test_token_forgery_and_expiry():
    t = security.make_token(1, "a", "admin")
    assert security.parse_token(t)["sub"] == "a"
    payload, sig = t.split(".")
    assert security.parse_token(payload + "." + sig[:-2] + "xx") is None
    assert security.parse_token(security.make_token(1, "a", "admin", ttl=-5)) is None


def test_requires_auth(client):
    assert client.get("/api/cases").status_code == 401
    assert client.get("/api/cases", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_bad_login(client):
    assert client.post("/api/auth/login", json={"username": "admin", "password": "nope"}).status_code == 401


def test_viewer_cannot_write(client, auth):
    client.post("/api/users", headers=auth, json={"username": "vera", "password": "viewer-pass-1", "role": "viewer"})
    tok = client.post("/api/auth/login", json={"username": "vera", "password": "viewer-pass-1"}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/cases", headers=h).status_code == 200
    assert client.post("/api/cases", headers=h, json={"name": "x"}).status_code == 403
    assert client.get("/api/users", headers=h).status_code == 403


# --- detection engine -------------------------------------------------------------

def test_demo_analysis_finds_attack_chain(client, auth, demo_case):
    a = client.get(f"/api/cases/{demo_case}/analysis", headers=auth).json()
    ids = {d["technique_id"] for d in a["detections"]}
    assert {"T1070.001", "T1059.001", "T1036.005", "T1568.002", "T1048", "T1136.001"} <= ids
    assert a["risk"]["level"] == "Critical" and a["risk"]["score"] >= 70
    assert any(d["source"] == "ioc" for d in a["detections"])      # seeded C2 IP IOC matched
    assert all(d["evidence"] for d in a["detections"])             # every finding is explainable
    assert any(m["count"] for m in a["matrix"])


def test_clean_host_is_low_risk():
    ev = {"running-processes": [{"pid": 1, "name": "svchost.exe", "exe": "C:\\Windows\\System32\\svchost.exe", "cmdline": "svchost.exe -k x"}],
          "installed-programs": [{"name": "Google Chrome", "install_date": "2025-01-01"}]}
    r = intel.analyze(ev)
    assert r["risk"]["level"] == "Low" and r["risk"]["score"] < 15


def test_masquerade_and_encoded_powershell():
    ev = {"running-processes": [
        {"pid": 9, "name": "lsass.exe", "exe": "C:\\Users\\Public\\lsass.exe", "cmdline": ""},
        {"pid": 8, "name": "powershell.exe", "exe": "C:\\Windows\\System32\\powershell.exe", "cmdline": "powershell -enc QQBBAEEAQQBBAEEAQQBBAEEAQQBBAEEAQQBBAA=="}]}
    ids = {d["technique_id"] for d in intel.analyze(ev)["detections"]}
    assert {"T1036.005", "T1059.001"} <= ids


def test_usb_peripherals_not_flagged_as_storage():
    r = intel.analyze({"usb-history": [{"device_name": "Logitech USB Receiver", "vendor": "Logitech", "last_connected": "2026-01-01 10:00:00"}]})
    assert not r["detections"]


def test_ioc_matching_case_insensitive():
    ev = {"dns-cache": [{"hostname": "Evil.Example.NET", "data": "1.2.3.4"}]}
    m = intel.match_iocs(ev, [{"id": 1, "kind": "domain", "value": "evil.example.net"}])
    assert len(m) == 1


def test_risk_diminishing_returns():
    many_low = [{"severity": "low"}] * 10
    one_crit = [{"severity": "critical"}] * 2
    assert intel.compute_risk(one_crit)["score"] > intel.compute_risk(many_low)["score"]


# --- custody chain & integrity ----------------------------------------------------

def test_chain_valid_then_tamper_detected(client, auth, demo_case):
    assert client.post(f"/api/cases/{demo_case}/verify", headers=auth).json()["ok"] is True
    c = client.get(f"/api/cases/{demo_case}/custody", headers=auth).json()
    assert c["chain"]["valid"] and c["chain"]["entries"] >= 14

    # an attacker with DB access rewrites history: change an item count in an old entry
    conn = sqlite3.connect(os.environ["DFT_DB"])
    first_collect = conn.execute("SELECT id FROM custody_log WHERE case_id=? AND action='collect' ORDER BY id LIMIT 1", (demo_case,)).fetchone()[0]
    conn.execute("UPDATE custody_log SET item_count = 9999 WHERE id = ?", (first_collect,))
    conn.commit()
    r = client.post(f"/api/cases/{demo_case}/verify", headers=auth).json()
    assert r["ok"] is False and r["chain"]["broken_at"] == first_collect
    conn.execute("UPDATE custody_log SET item_count = (SELECT item_count FROM evidence WHERE case_id=? AND artifact_type='system-info') WHERE id = ?", (demo_case, first_collect))
    conn.commit()
    conn.close()


def test_evidence_tamper_detected(client, auth):
    cid = client.post("/api/cases", headers=auth, json={"name": "tamper test"}).json()["id"]
    db.store_evidence(cid, "usb-history", [{"device_name": "A"}])
    assert client.post(f"/api/cases/{cid}/verify", headers=auth).json()["ok"]
    conn = sqlite3.connect(os.environ["DFT_DB"])
    conn.execute("UPDATE evidence SET data_json = '[{\"device_name\": \"B\"}]' WHERE case_id = ?", (cid,))
    conn.commit()
    conn.close()
    r = client.post(f"/api/cases/{cid}/verify", headers=auth).json()
    assert r["ok"] is False and len(r["evidence_mismatches"]) == 1


# --- evidence, diff, search, exports ------------------------------------------------

def test_versions_and_diff(client, auth):
    cid = client.post("/api/cases", headers=auth, json={"name": "diff test"}).json()["id"]
    db.store_evidence(cid, "installed-programs", [{"name": "A"}, {"name": "B"}])
    assert client.get(f"/api/cases/{cid}/evidence/installed-programs/diff", headers=auth).json()["available"] is False
    db.store_evidence(cid, "installed-programs", [{"name": "B"}, {"name": "C"}])
    d = client.get(f"/api/cases/{cid}/evidence/installed-programs/diff", headers=auth).json()
    assert d["added"] == [{"name": "C"}] and d["removed"] == [{"name": "A"}] and d["unchanged"] == 1
    ov = client.get(f"/api/cases/{cid}/evidence", headers=auth).json()
    assert ov[0]["versions"] == 2


def test_evidence_search_and_browser_flatten(client, auth, demo_case):
    r = client.get(f"/api/cases/{demo_case}/evidence/browser-history?q=mega", headers=auth).json()
    assert r["total"] == 1 and all("browser" in row for row in r["rows"])


def test_timeline_filter_and_csv(client, auth, demo_case):
    t = client.get(f"/api/cases/{demo_case}/timeline?category=USB", headers=auth).json()
    assert t["total"] == 2
    csv_text = client.get(f"/api/cases/{demo_case}/export/timeline.csv", headers=auth).text
    assert csv_text.startswith("time_str,category,detail")


def test_bundle_manifest(client, auth, demo_case):
    b = client.get(f"/api/cases/{demo_case}/export/bundle.json", headers=auth).json()
    assert set(b["manifest"]) == set(b["evidence"]) and len(b["bundle_sha256"]) == 64


def test_upload_is_hashed(client, auth, demo_case):
    r = client.post(f"/api/cases/{demo_case}/files", headers=auth, files={"file": ("note.txt", b"hello")})
    assert r.json()["sha256"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_ioc_and_annotation_crud(client, auth, demo_case):
    i = client.post(f"/api/cases/{demo_case}/iocs", headers=auth, json={"kind": "domain", "value": "mega.nz", "note": "cloud"}).json()["id"]
    assert any(x["id"] == i for x in client.get(f"/api/cases/{demo_case}/iocs", headers=auth).json())
    client.delete(f"/api/cases/{demo_case}/iocs/{i}", headers=auth)
    assert not any(x["id"] == i for x in client.get(f"/api/cases/{demo_case}/iocs", headers=auth).json())
    assert client.post(f"/api/cases/{demo_case}/iocs", headers=auth, json={"kind": "bogus", "value": "xx"}).status_code == 422
    client.post(f"/api/cases/{demo_case}/annotations", headers=auth, json={"text": "Looks bad", "ref_type": "detection", "ref_key": "D001"})
    assert client.get(f"/api/cases/{demo_case}/annotations", headers=auth).json()[0]["text"] == "Looks bad"


def test_case_update_validation(client, auth, demo_case):
    assert client.patch(f"/api/cases/{demo_case}", headers=auth, json={"status": "bogus"}).status_code == 400
    assert client.patch(f"/api/cases/{demo_case}", headers=auth, json={"status": "in-review"}).json()["status"] == "in-review"


def test_collection_job_survives_collector_failure(client, auth):
    cid = client.post("/api/cases", headers=auth, json={"name": "job test"}).json()["id"]
    jid = client.post(f"/api/cases/{cid}/collect", headers=auth, json={"artifacts": ["system-info", "usb-history"]}).json()["job_id"]
    for _ in range(100):
        j = client.get(f"/api/jobs/{jid}", headers=auth).json()
        if j["status"] == "finished":
            break
        time.sleep(0.1)
    assert j["done"] == 2 and j["results"]["system-info"]["ok"] is True
    assert client.post(f"/api/cases/{cid}/collect", headers=auth, json={"artifacts": ["nope"]}).status_code == 400


def test_report_generation_and_download(client, auth, demo_case):
    r = client.post(f"/api/cases/{demo_case}/report", headers=auth)
    assert r.status_code == 200, r.text
    pdf = client.get(f"/api/cases/{demo_case}/report/download", headers=auth)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"


def test_frontend_served(client):
    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["status"] == "ok"
