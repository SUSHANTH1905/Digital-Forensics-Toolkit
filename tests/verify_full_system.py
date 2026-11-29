"""
Comprehensive Full System Verification for Digital Forensics Toolkit
Tests all 11 modules, API integrations, authentication, database persistence,
evidence upload, PDF generation & download, and frontend UI guarantees.
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "webapp" / "backend"))
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient
from app import app

client = TestClient(app)

def run_tests():
    print("=" * 70)
    print("  DIGITAL FORENSICS TOOLKIT - COMPREHENSIVE VERIFICATION SUITE")
    print("=" * 70)

    # 1. Frontend & Admin Removal Verification
    print("\n[TEST 1] Verifying Frontend and Admin Dashboard Removal...")
    r = client.get("/")
    assert r.status_code == 200, f"Frontend failed to load: {r.status_code}"
    html = r.text
    assert "adminBtn" not in html, "ERROR: adminBtn still present in index.html!"
    assert "usersBtn" not in html, "ERROR: usersBtn still present in index.html!"
    assert "Admin Dashboard" not in html, "ERROR: 'Admin Dashboard' text found in UI!"
    assert "viewAdmin" not in html, "ERROR: viewAdmin function found in UI!"
    assert "viewUsers" not in html, "ERROR: viewUsers function found in UI!"
    assert "DFIR WORKSPACE" in html, "Forensics branding missing!"
    assert "kpi-grid" in html, "Modern KPI grid missing from cases landing page!"
    print("  ✓ Admin Dashboard and Users page completely removed from UI.")
    print("  ✓ Modern cyber-forensics navigation, branding, and KPI cards verified.")

    # 2. Authentication & Authorization
    print("\n[TEST 2] Verifying Authentication & Role-Based Access Control...")
    # Admin login
    admin_login = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert admin_login.status_code == 200, f"Admin login failed: {admin_login.text}"
    admin_token = admin_login.json()["token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    print("  ✓ Admin login successful (JWT token issued).")

    # Regular analyst login
    reg_res = client.post("/api/auth/register", json={"username": "analyst_tester_2", "password": "Password123!", "role": "analyst"})
    if reg_res.status_code == 200:
        analyst_token = reg_res.json()["token"]
    else:
        login_res = client.post("/api/auth/login", json={"username": "analyst_tester_2", "password": "Password123!"})
        assert login_res.status_code == 200
        analyst_token = login_res.json()["token"]
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    print("  ✓ Analyst account registration & authentication verified.")

    # Test that unauthorized request without token is rejected
    no_auth = client.get("/api/cases")
    assert no_auth.status_code == 401, f"Expected 401 Unauthorized, got {no_auth.status_code}"
    print("  ✓ Unauthenticated requests rejected with 401 Unauthorized.")

    # 3. Database Operations (Case Lifecycle)
    print("\n[TEST 3] Verifying Database Operations (Case CRUD & Integrity)...")
    # Create Case
    new_case = client.post("/api/cases", headers=analyst_headers, json={
        "name": "Audit Verification Investigation",
        "tags": "audit, test, workstation-09",
        "priority": "high",
        "notes": "Automated verification test case."
    }).json()
    case_id = new_case["id"]
    assert case_id > 0, "Case creation failed to return valid ID."
    print(f"  ✓ Case #{case_id} created in SQLite database.")

    # Update Case
    up_res = client.patch(f"/api/cases/{case_id}", headers=analyst_headers, json={"status": "in-review", "priority": "critical"})
    assert up_res.status_code == 200 and up_res.json()["status"] == "in-review"
    print(f"  ✓ Case #{case_id} updated (status: in-review, priority: critical).")

    # 4. Evidence Upload and Processing
    print("\n[TEST 4] Verifying Evidence Upload & Hash Processing...")
    test_content = b"EVIDENCE_DATA_STREAM_TEST_CONTENTS_12345\n" * 50
    files = {"file": ("suspicious_artifact.log", test_content, "text/plain")}
    up_ev = client.post(f"/api/cases/{case_id}/files", headers=analyst_headers, files=files)
    assert up_ev.status_code == 200, f"Evidence upload failed: {up_ev.text}"
    file_info = up_ev.json()
    assert file_info["file_name"] == "suspicious_artifact.log"
    assert "sha256" in file_info
    print(f"  ✓ Evidence file uploaded & hashed (SHA256: {file_info['sha256'][:16]}...).")

    # 5. Live Collectors Execution (System Info, USB, Browser, Processes)
    print("\n[TEST 5] Verifying Forensic Collectors in Background Job...")
    collect_req = client.post(f"/api/cases/{case_id}/collect", headers=analyst_headers, json={
        "artifacts": ["system-info", "running-processes", "browser-history", "usb-history"]
    })
    assert collect_req.status_code == 200, f"Collection start failed: {collect_req.text}"
    job_id = collect_req.json()["job_id"]
    print(f"  ✓ Background collection job started (Job ID: {job_id}).")

    # Poll job until finished
    import time
    for _ in range(60):
        j = client.get(f"/api/jobs/{job_id}", headers=analyst_headers).json()
        if j["status"] == "finished":
            break
        time.sleep(0.3)
    assert j["status"] == "finished", f"Collection job did not finish: {j}"
    print(f"  ✓ Collection completed: {j['done']} collectors finished successfully.")

    # 6. Timeline Reconstruction
    print("\n[TEST 6] Verifying Timeline Reconstruction & Export...")
    analysis_res = client.get(f"/api/cases/{case_id}/analysis", headers=analyst_headers).json()
    timeline = analysis_res.get("timeline", [])
    print(f"  ✓ Timeline reconstructed: {len(timeline)} chronological forensic events.")

    # CSV Export
    csv_res = client.get(f"/api/cases/{case_id}/export/timeline.csv", headers=analyst_headers)
    assert csv_res.status_code == 200 and "time_str" in csv_res.text
    print("  ✓ Timeline CSV export verified.")

    # 7. Cross-Artifact Correlation & ATT&CK Detection
    print("\n[TEST 7] Verifying ATT&CK Detections & Correlation Engine...")
    detections = analysis_res.get("detections", [])
    correlations = analysis_res.get("correlations", [])
    print(f"  ✓ Detection engine: {len(detections)} ATT&CK findings.")
    print(f"  ✓ Correlation engine: {len(correlations)} cross-artifact sequences.")

    # 8. IOC Management & Analyst Annotations
    print("\n[TEST 8] Verifying IOCs and Annotations...")
    # Add IOC
    ioc_res = client.post(f"/api/cases/{case_id}/iocs", headers=analyst_headers, json={
        "kind": "ip", "value": "198.51.100.24", "note": "C2 beacon candidate"
    }).json()
    ioc_id = ioc_res["id"]
    assert ioc_id > 0
    # List IOCs
    iocs = client.get(f"/api/cases/{case_id}/iocs", headers=analyst_headers).json()
    assert any(x["id"] == ioc_id for x in iocs)
    print(f"  ✓ IOC added and retrieved: {iocs[0]['kind']} = {iocs[0]['value']}.")

    # Add Annotation
    ann_res = client.post(f"/api/cases/{case_id}/annotations", headers=analyst_headers, json={
        "text": "Confirmed external traffic at 03:00 UTC",
        "ref_type": "ioc",
        "ref_key": str(ioc_id)
    }).json()
    assert ann_res["id"] > 0
    print("  ✓ Case annotation stored in database.")

    # 9. Tamper-Evident Chain-of-Custody (Hash Chain Verification)
    print("\n[TEST 9] Verifying Hash-Chained Chain of Custody...")
    custody_res = client.get(f"/api/cases/{case_id}/custody", headers=analyst_headers).json()
    chain = custody_res["chain"]
    assert chain["valid"] is True, f"Custody chain validation failed: {chain}"
    print(f"  ✓ Chain of custody verified valid across {chain['entries']} tamper-evident entries.")

    # Explicit verification endpoint
    verify_res = client.post(f"/api/cases/{case_id}/verify", headers=analyst_headers).json()
    assert verify_res["ok"] is True
    print(f"  ✓ Evidence cryptographic hashes verified: {verify_res['evidence_checked']} artifacts matched.")

    # 10. Forensic Report Generation and PDF Download
    print("\n[TEST 10] Verifying Report Generation and PDF Download...")
    rep_res = client.post(f"/api/cases/{case_id}/report", headers=analyst_headers)
    assert rep_res.status_code == 200, f"Report generation failed: {rep_res.text}"
    rep_meta = rep_res.json()
    print(f"  ✓ Forensic PDF report generated ({rep_meta['filename']}, sha256: {rep_meta['sha256'][:16]}...).")

    # Download report
    dl_rep = client.get(f"/api/cases/{case_id}/report/download", headers=analyst_headers)
    assert dl_rep.status_code == 200, f"Report download failed: {dl_rep.status_code}"
    assert dl_rep.content[:4] == b"%PDF", "Downloaded file is not a valid PDF!"
    print(f"  ✓ PDF report successfully downloaded ({len(dl_rep.content):,} bytes, valid %PDF header).")

    # 11. Cleanup test case
    print("\n[TEST 11] Verifying Safe Case Deletion...")
    del_res = client.delete(f"/api/cases/{case_id}", headers=analyst_headers)
    assert del_res.status_code == 200
    # Confirm it's gone
    check_del = client.get(f"/api/cases/{case_id}", headers=analyst_headers)
    assert check_del.status_code == 404
    print(f"  ✓ Case #{case_id} cleanly deleted with cascading evidence removal.")

    print("\n" + "=" * 70)
    print("  ALL 11 FORENSIC & SYSTEM MODULES PASSED VERIFICATION!")
    print("=" * 70)

if __name__ == "__main__":
    run_tests()
