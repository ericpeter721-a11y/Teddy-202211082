import pytest
import sys
import pathlib

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent / 'app'
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from main import app, db, User


@pytest.fixture
def client():
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['WTF_CSRF_ENABLED'] = False

    with app.app_context():
        db.drop_all()
        db.create_all()
        user = User(username='testuser', email='test@example.com', email_2fa_enabled=False)
        user.set_password('password123')
        db.session.add(user)
        db.session.commit()

        with app.test_client() as client:
            yield client

        db.session.remove()
        db.drop_all()


def test_unauthenticated_redirect(client):
    response = client.get('/dashboard')
    assert response.status_code == 302
    assert '/login' in response.location


def test_unauthenticated_api_401(client):
    response = client.get('/api/scan/results')
    assert response.status_code == 401


def test_login_success(client):
    response = client.post('/login', data={
        'username': 'testuser',
        'password': 'password123'
    }, follow_redirects=True)
    assert response.status_code == 200
    assert b'dashboard' in response.data or b'Dashboard' in response.data or b'WiFi Security' in response.data


def test_login_failure(client):
    response = client.post('/login', data={
        'username': 'testuser',
        'password': 'wrongpassword'
    })
    assert response.status_code == 200
    assert b'Invalid credentials' in response.data


def test_export_csv_authenticated(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/export/csv')
    assert response.status_code == 200
    assert response.mimetype == 'text/csv'
    assert b'SSID,BSSID,Channel' in response.data


def test_export_pdf_authenticated(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/export/pdf')
    assert response.status_code == 200
    assert response.mimetype == 'application/pdf'


def test_audit_logs_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/audit-logs')
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert isinstance(data, list)


def test_topology_page_authenticated(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/topology')
    assert response.status_code == 200
    assert b'Network Topology' in response.data


def test_rogue_check_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/scan/rogue_check')
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert data.get('status') == 'success'
    assert 'rogue_aps' in data


def test_ai_copilot_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.post('/api/ai/copilot', json={'prompt': 'Audit network risks'})
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert data.get('status') == 'success'
    assert 'response' in data


def test_register_gmail_validation(client):
    # Non-gmail email should fail
    resp_bad = client.post('/register', data={
        'username': 'newuser1',
        'email': 'user@yahoo.com',
        'password': 'password123',
        'confirm': 'password123'
    })
    assert b'Only @gmail.com email addresses are allowed' in resp_bad.data

    # Valid @gmail.com email should succeed
    resp_good = client.post('/register', data={
        'username': 'newuser2',
        'email': 'user@gmail.com',
        'password': 'password123',
        'confirm': 'password123'
    }, follow_redirects=True)
    assert resp_good.status_code == 200
    assert b'Dashboard' in resp_good.data or b'dashboard' in resp_good.data


def test_report_summary_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/report/summary')
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert 'summary' in data
    summary = data['summary']
    assert 'networks_count' in summary
    assert 'clients_count' in summary
    assert 'alerts_count' in summary
    assert 'risk' in summary
    assert 'counts' in summary


def test_reported_issues_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    response = client.get('/api/reported-issues')
    assert response.status_code == 200
    assert response.is_json
    data = response.get_json()
    assert data.get('status') == 'success'
    assert 'issues' in data
    assert len(data['issues']) > 0
    issue = data['issues'][0]
    assert 'coordinates_formatted' in issue
    assert 'image_url' in issue


def test_resident_page_and_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    
    # Test resident page route
    resp_page = client.get('/resident')
    assert resp_page.status_code == 200
    assert b'Resident Portal' in resp_page.data or b'Recent Activity' in resp_page.data

    # Test resident activities with empty state (New Resident)
    resp_empty = client.get('/api/resident/activities?resident=New%20Resident%20(Apt%201A)')
    assert resp_empty.status_code == 200
    data_empty = resp_empty.get_json()
    assert data_empty.get('status') == 'success'
    assert len(data_empty.get('activities', [])) == 0

    # Test resident activities with existing activity (Jane Doe)
    resp_active = client.get('/api/resident/activities?resident=Jane%20Doe%20(Apt%204B)')
    assert resp_active.status_code == 200
    data_active = resp_active.get_json()
    assert len(data_active.get('activities', [])) > 0

    # Test posting new activity
    resp_post = client.post('/api/resident/activities', json={
        'resident': 'New Resident (Apt 1A)',
        'type': 'Security Check',
        'details': 'Performed initial network security diagnostic.'
    })
    assert resp_post.status_code == 200
    assert resp_post.get_json().get('status') == 'success'


def test_analytics_and_vulnerabilities(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})

    # Analytics page & API
    res_analytics = client.get('/analytics')
    assert res_analytics.status_code == 200
    assert b'Signal Telemetry' in res_analytics.data or b'Signal Analytics' in res_analytics.data

    res_data = client.get('/api/analytics/data')
    assert res_data.status_code == 200
    assert res_data.get_json().get('status') == 'success'

    # Vulnerabilities page
    res_vuln = client.get('/vulnerabilities')
    assert res_vuln.status_code == 200
    assert b'Vulnerability Knowledgebase' in res_vuln.data or b'Advisory' in res_vuln.data

    # Copilot history API
    res_hist = client.get('/api/ai/copilot/history')
    assert res_hist.status_code == 200
    assert res_hist.get_json().get('status') == 'success'


def test_audit_stress_test_api(client):
    client.post('/login', data={'username': 'testuser', 'password': 'password123'})
    resp = client.post('/api/audit/stress_test', json={
        'bssid': '00:11:22:33:44:55',
        'strategy': 'common'
    })
    assert resp.status_code == 200
    data = resp.get_json()
    assert data.get('status') == 'success'
    assert 'entropy' in data







