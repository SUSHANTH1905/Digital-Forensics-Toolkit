import requests
import sys

BASE = 'http://localhost:8080'

def test_all():
    print("Starting verification of Admin-Only Database Security...")
    # 1. Check frontend HTML
    r = requests.get(BASE + '/')
    assert r.status_code == 200, f'Frontend status: {r.status_code}'
    html = r.text
    assert 'Download DB' not in html, 'Found Download DB in HTML!'
    assert 'Download Database (.db)' not in html, 'Found Download Database (.db) in cases view!'
    assert 'Admin Dashboard' not in html, 'Admin Dashboard must be completely removed from HTML UI!'
    assert 'adminBtn' not in html, 'adminBtn must be completely removed from HTML UI!'
    assert 'usersBtn' not in html, 'usersBtn must be completely removed from HTML UI!'
    print('  [PASS] Frontend index.html verification passed (Admin Dashboard and Users UI completely removed)')

    # 2. Register/login as regular user
    reg_res = requests.post(BASE + '/api/auth/register', json={'username': 'analyst_audit_user', 'password': 'Password123!', 'role': 'admin'})
    if reg_res.status_code == 200:
        token_user = reg_res.json()['token']
        assert reg_res.json()['user']['role'] == 'analyst', 'Security failure: public registration granted admin role!'
    else:
        login_res = requests.post(BASE + '/api/auth/login', json={'username': 'analyst_audit_user', 'password': 'Password123!'})
        assert login_res.status_code == 200, f"Login failed: {login_res.text}"
        token_user = login_res.json()['token']
        assert login_res.json()['user']['role'] == 'analyst'

    user_headers = {'Authorization': f'Bearer {token_user}'}

    # Test 403 Forbidden for normal user
    endpoints_to_block = [
        ('GET', '/api/admin/database/overview'),
        ('GET', '/api/admin/database/tables/cases'),
        ('DELETE', '/api/admin/database/tables/cases/999'),
        ('PATCH', '/api/admin/database/tables/cases/999'),
        ('GET', '/api/admin/database/download'),
        ('GET', '/api/database/download'),
        ('GET', '/api/users'),
        ('POST', '/api/users'),
    ]

    for method, ep in endpoints_to_block:
        res = requests.request(method, BASE + ep, headers=user_headers, json={'updates': {}} if method == 'PATCH' else None)
        assert res.status_code == 403, f'Security leak! Regular user got {res.status_code} on {method} {ep}: {res.text}'
        print(f'  [PASS] Verified 403 Forbidden for normal user on {method} {ep}')

    # 3. Test Admin user
    login_admin = requests.post(BASE + '/api/auth/login', json={'username': 'admin', 'password': 'admin'})
    assert login_admin.status_code == 200, f'Admin login failed: {login_admin.text}'
    token_admin = login_admin.json()['token']
    admin_headers = {'Authorization': f'Bearer {token_admin}'}

    # Admin Overview
    overview_res = requests.get(BASE + '/api/admin/database/overview', headers=admin_headers)
    assert overview_res.status_code == 200, f'Admin overview failed: {overview_res.text}'
    overview = overview_res.json()
    print('  [PASS] Admin Database Overview:', overview['sqlite_version'], overview['file_size_formatted'], overview['integrity_check'], overview['tables'])

    # Admin Table Records
    tables_res = requests.get(BASE + '/api/admin/database/tables/cases', headers=admin_headers)
    assert tables_res.status_code == 200, f'Admin table records failed: {tables_res.text}'
    cases_data = tables_res.json()
    print(f'  [PASS] Admin Table Explorer: total {cases_data["total"]} cases retrieved')

    # Admin DB download
    dl_res = requests.get(BASE + '/api/admin/database/download', headers=admin_headers)
    assert dl_res.status_code == 200, f'Admin DB download failed: {dl_res.text}'
    assert len(dl_res.content) > 100000, f'Downloaded DB seems too small ({len(dl_res.content)} bytes)'
    print(f'  [PASS] Admin Database Download: successfully downloaded {len(dl_res.content):,} bytes')

    print('\n>>> ALL SECURITY AND FUNCTIONAL REQUIREMENTS VERIFIED SUCCESSFULLY! <<<')

if __name__ == '__main__':
    test_all()
