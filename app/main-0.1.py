import os
import pathlib
import sys
import threading
import time
import subprocess
import uuid
import socket
import json
import random
import string
import platform
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, jsonify, redirect, url_for, session, Response, send_file
from flask_socketio import SocketIO, emit
from werkzeug.middleware.proxy_fix import ProxyFix
import pyotp
import requests as http_requests

ROOT_DIR = pathlib.Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scanner import scan_networks, get_clients, analyze_alerts, get_system_info, vendor_from_bssid
from models import db, User, Device, NetworkRecord, ScanSession, EmailCode
import email_service

def _load_or_create_secret_key():
    key_file = ROOT_DIR / 'data' / 'secret_key'
    try:
        if key_file.exists():
            return key_file.read_text().strip()
        import secrets
        key = secrets.token_hex(32)
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(key)
        return key
    except Exception:
        return 'dev-secret-key'


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', _load_or_create_secret_key())
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_PERMANENT'] = False

# Database (SQLite) for persistent user storage
DB_PATH = ROOT_DIR / 'data' / 'users.db'
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{DB_PATH}'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)


def _ensure_schema_upgrades():
    from sqlalchemy import text
    try:
        cols = {row[1] for row in db.session.execute(text('PRAGMA table_info(users)')).fetchall()}
        if 'email' not in cols:
            db.session.execute(text('ALTER TABLE users ADD COLUMN email VARCHAR(255)'))
        if 'email_2fa_enabled' not in cols:
            db.session.execute(text('ALTER TABLE users ADD COLUMN email_2fa_enabled BOOLEAN DEFAULT 1'))
        db.session.commit()
    except Exception:
        db.session.rollback()


with app.app_context():
    db.create_all()
    _ensure_schema_upgrades()

socketio = SocketIO(app, cors_allowed_origins='*', async_mode='threading')

CAPTURE_DIR = ROOT_DIR / 'data' / 'captures'
CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'admin123')
AI_API_KEY = os.environ.get('AI_API_KEY', os.environ.get('OPENAI_API_KEY', ''))
AI_API_BASE = os.environ.get('AI_API_BASE', 'https://api.openai.com/v1')
AI_MODEL = os.environ.get('AI_MODEL', 'gpt-4o-mini')

def get_default_interface():
    interface = os.environ.get('WIFI_INTERFACE')
    if interface:
        return interface
    if platform.system() == 'Windows':
        try:
            io = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'], capture_output=True, text=True, timeout=10).stdout
            for line in io.splitlines():
                s = line.strip()
                if s.startswith('Name') and ':' in s:
                    val = s.split(':', 1)[1].strip()
                    if val:
                        return val
        except Exception:
            pass
        return 'Wi-Fi'
    return 'wlan0'


state = {
    'scan_running': False,
    'scan_started_at': None,
    'scan_message': '',
    'networks': [],
    'clients': {},
    'alerts': [],
    'captures': [],
    'system': get_system_info(interface=get_default_interface())
}

state_lock = threading.Lock()
scan_thread = None
scan_thread_lock = threading.Lock()
capture_process = None
capture_lock = threading.Lock()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('authenticated'):
            if request.path.startswith('/api/'):
                return jsonify({'error': 'authentication_required'}), 401
            return redirect(url_for('login', next=request.path))
        return f(*args, **kwargs)
    return decorated


@app.context_processor
def inject_user():
    return {
        'logged_in': session.get('authenticated', False),
        'username': session.get('username', '')
    }


def is_process_running(process):
    return process is not None and process.poll() is None


def get_capture_filename():
    timestamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
    return CAPTURE_DIR / f'capture-{timestamp}'


def _start_windows_capture(target):
    result = subprocess.run(
        ['pktmon', 'start', '--capture', '--pkt-size', '0', '--file-name', str(target)],
        capture_output=True, text=True, timeout=15
    )
    if result.returncode != 0:
        err = (result.stderr or result.stdout or '').strip()
        raise RuntimeError(f'pktmon failed: {err}')


def _stop_windows_capture(target):
    result = subprocess.run(['pktmon', 'stop'], capture_output=True, text=True, timeout=15)
    raw_err = (result.stderr or result.stdout or '').strip()
    if result.returncode != 0 and 'not running' not in raw_err.lower():
        raise RuntimeError(f'pktmon stop failed: {raw_err}')
    pcap_path = target.with_suffix('.pcap')
    convert = subprocess.run(
        ['pktmon', 'etl2pcap', str(target), '-o', str(pcap_path)],
        capture_output=True, text=True, timeout=30
    )
    if pcap_path.exists():
        try:
            target.unlink()
        except OSError:
            pass
        return pcap_path
    conv_err = (convert.stderr or convert.stdout or '').strip()
    raise RuntimeError(f'pktmon etl2pcap failed: {conv_err}, raw capture left at {target}')


def _generate_otp_code():
    return ''.join(random.choices(string.digits, k=6))


def _send_otp_email(user):
    code = _generate_otp_code()
    now = datetime.utcnow()
    EmailCode.query.filter_by(user_id=user.id, used=False).delete()
    db.session.add(EmailCode(
        user_id=user.id,
        email=user.email or '',
        code=code,
        purpose='login',
        created_at=now,
        expires_at=now + timedelta(minutes=5)
    ))
    db.session.commit()
    return code


def _verify_otp(user, code):
    if not code:
        return False
    record = EmailCode.query.filter_by(user_id=user.id, code=code, used=False).order_by(EmailCode.id.desc()).first()
    if not record:
        return False
    if datetime.utcnow() > record.expires_at:
        return False
    record.used = True
    db.session.commit()
    return True


@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('authenticated') and not session.get('2fa_pending'):
        return redirect(url_for('dashboard'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        totp_code = request.form.get('totp_code', '')
        otp_code = request.form.get('otp_code', '')

        # Handle 2FA verification step (email OTP or TOTP)
        if session.get('2fa_pending'):
            username = session.get('2fa_user', '')
            user = User.query.filter_by(username=username).first()
            if not user:
                session.pop('2fa_pending', None)
                session.pop('2fa_user', None)
            elif user.totp_secret and user.totp_enabled:
                totp = pyotp.TOTP(user.totp_secret)
                if totp_code and totp.verify(totp_code):
                    session['authenticated'] = True
                    session['username'] = username
                    session.pop('2fa_pending', None)
                    session.pop('2fa_user', None)
                    return redirect(request.args.get('next') or url_for('dashboard'))
                else:
                    error = 'Invalid 2FA code'
                    return render_template('verify_2fa.html', error=error, username=username, verify_email=user.email)
            elif otp_code:
                if _verify_otp(user, otp_code):
                    session['authenticated'] = True
                    session['username'] = username
                    session.pop('2fa_pending', None)
                    session.pop('2fa_user', None)
                    return redirect(request.args.get('next') or url_for('dashboard'))
                else:
                    error = 'Invalid or expired code'
                    return render_template('verify_2fa.html', error=error, username=username, verify_email=user.email)
            else:
                session.pop('2fa_pending', None)
                session.pop('2fa_user', None)

        # Try DB-backed user
        try:
            user = User.query.filter_by(username=username).first()
        except Exception:
            user = None

        if user and user.check_password(password):
            session['2fa_pending'] = True
            session['2fa_user'] = username
            # Email OTP is the primary 2FA when the user has an email
            if user.email and user.email_2fa_enabled:
                otp_code = _send_otp_email(user)
                try:
                    email_service.send_login_code(user.email, otp_code, user.username)
                except Exception as e:
                    print(f"[*] OTP Code for {user.username} is: {otp_code} (Email fail/not configured: {e})")
                    if email_service.is_configured():
                        session.pop('2fa_pending', None)
                        session.pop('2fa_user', None)
                        error = 'Could not email your login code. Contact the administrator.'
                        return render_template('login.html', error=error)
                return render_template('verify_2fa.html', username=username, verify_email=user.email)
            # Fall back to TOTP app
            if user.totp_enabled and user.totp_secret:
                return render_template('verify_2fa.html', username=username)
            # No 2FA method -> straight in
            session['authenticated'] = True
            session['username'] = username
            session.pop('2fa_pending', None)
            session.pop('2fa_user', None)
            return redirect(request.args.get('next') or url_for('dashboard'))

        # If no users exist yet, allow creating the initial admin from env vars
        try:
            user_count = User.query.count()
        except Exception:
            user_count = 0

        if user_count == 0 and username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            new_admin = User(username=username)
            new_admin.set_password(password)
            db.session.add(new_admin)
            db.session.commit()
            session['authenticated'] = True
            session['username'] = username
            return redirect(request.args.get('next') or url_for('dashboard'))

        error = 'Invalid credentials'

    return render_template('login.html', error=error)


@app.route('/register', methods=['GET', 'POST'])
def register():
    if session.get('authenticated'):
        return redirect(url_for('dashboard'))

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm', '')

        if not username or not email or not password or not confirm:
            error = 'All fields are required'
        elif len(username) < 3:
            error = 'Username must be at least 3 characters'
        elif '@' not in email or '.' not in email:
            error = 'Please enter a valid email address'
        elif len(password) < 8:
            error = 'Password must be at least 8 characters'
        elif password != confirm:
            error = 'Passwords do not match'
        else:
            try:
                if User.query.filter_by(username=username).first():
                    error = 'Username is already taken'
                elif User.query.filter_by(email=email).first():
                    error = 'Email is already registered'
            except Exception:
                error = 'Registration unavailable right now'

        if not error:
            try:
                user = User(username=username, email=email, email_2fa_enabled=True)
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
            except Exception:
                db.session.rollback()
                error = 'Could not create account'

        if not error:
            try:
                email_service.send_welcome_email(email, username)
            except Exception:
                pass
            session['authenticated'] = True
            session['username'] = username
            return redirect(url_for('dashboard'))

    return render_template('register.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def index():
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')


@app.route('/clients')
@login_required
def clients():
    return render_template('clients.html')


@app.route('/heatmap')
@login_required
def heatmap():
    return render_template('heatmap.html')


@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html')


@app.route('/capture')
@login_required
def capture():
    return render_template('capture.html')


@app.route('/reports')
@login_required
def reports():
    return render_template('reports.html')


@app.route('/devices')
@login_required
def devices():
    return render_template('devices.html')


@app.route('/setup-2fa')
@login_required
def setup_2fa():
    return render_template('setup_2fa.html')


@app.route('/verify-2fa')
def verify_2fa():
    return render_template('verify_2fa.html')


@app.route('/api/scan/start', methods=['POST'])
@login_required
def start_scan():
    interface = get_default_interface()
    with state_lock:
        if state['scan_running']:
            return jsonify({'status': 'already_running'})
    with scan_thread_lock:
        with state_lock:
            state['scan_running'] = True
            state['scan_started_at'] = datetime.utcnow().isoformat() + 'Z'
            state['scan_message'] = 'Scanning networks...'
            state['networks'] = scan_networks(interface=interface)
            state['clients'] = get_clients(interface=interface)
            state['alerts'] = analyze_alerts(state['networks'])
            state['system'] = get_system_info(interface=interface)
            state['system']['networks_cached'] = len(state['networks'])
            try:
                sess = ScanSession(started_at=datetime.utcnow())
                db.session.add(sess)
                db.session.commit()
                state['current_session_id'] = sess.id
            except Exception:
                state['current_session_id'] = None
        if not scan_thread or not scan_thread.is_alive():
            start_scan_thread()
    socketio.emit('scan_update', {
        'networks': state['networks'],
        'clients': state['clients'],
        'alerts': state['alerts'],
        'scan_running': True,
        'scan_message': 'Scan started'
    })
    return jsonify({'status': 'started', 'message': 'Scan started successfully'})


@app.route('/api/scan/stop', methods=['POST'])
@login_required
def stop_scan():
    with state_lock:
        state['scan_running'] = False
        state['scan_message'] = 'Scan stopped'
    try:
        if state.get('current_session_id'):
            session_rec = ScanSession.query.get(state['current_session_id'])
            if session_rec:
                session_rec.stopped_at = datetime.utcnow()
                session_rec.networks_found = len(state['networks'])
                session_rec.clients_found = sum(len(v) for v in state['clients'].values())
                try:
                    started = datetime.fromisoformat(state['scan_started_at'].replace('Z', '+00:00'))
                    session_rec.ran_for_seconds = int((datetime.utcnow() - started.replace(tzinfo=None)).total_seconds())
                except Exception:
                    pass
                db.session.commit()
            state['current_session_id'] = None
    except Exception:
        pass
    socketio.emit('scan_update', {
        'networks': state['networks'],
        'clients': state['clients'],
        'alerts': state['alerts'],
        'scan_running': False,
        'scan_message': 'Scan stopped by user'
    })
    return jsonify({'status': 'stopped', 'message': 'Scan stopped'})


@app.route('/api/scan/results', methods=['GET'])
@login_required
def scan_results():
    with state_lock:
        state['system']['networks_cached'] = len(state['networks'])
        return jsonify({
            'scan_running': state['scan_running'],
            'scan_started_at': state['scan_started_at'],
            'scan_message': state.get('scan_message', ''),
            'networks': state['networks'],
            'clients': state['clients'],
            'alerts': state['alerts']
        })


@app.route('/api/analyze/all', methods=['GET'])
@login_required
def analyze_all():
    analysis = []
    for net in state['networks']:
        analysis.append({
            'ssid': net.get('ssid'),
            'bssid': net.get('bssid'),
            'risk': 'medium' if net.get('encryption') == 'WEP' else 'low',
            'recommendation': 'Upgrade encryption to WPA3' if net.get('encryption') == 'WEP' else 'Monitor for suspicious activity'
        })
    return jsonify({'analysis': analysis})


@app.route('/api/analyze/ai', methods=['GET'])
@login_required
def analyze_ai():
    if not AI_API_KEY:
        return jsonify({'error': 'AI API key not configured. Set AI_API_KEY or OPENAI_API_KEY environment variable.'}), 400

    networks = state.get('networks', [])
    clients = state.get('clients', {})
    alerts = state.get('alerts', [])

    if not networks:
        return jsonify({'error': 'No scan data available. Run a scan first.'}), 400

    net_summary = []
    for n in networks:
        net_summary.append({
            'ssid': n.get('ssid'), 'channel': n.get('channel'),
            'signal_dbm': n.get('signal'), 'encryption': n.get('encryption'),
            'wps_enabled': n.get('wps'), 'pmf_supported': n.get('pmf'),
            'vendor': n.get('vendor')
        })

    client_count = sum(len(v) for v in clients.values())
    alert_summary = [{'type': a.get('type'), 'message': a.get('message')} for a in alerts]

    prompt = f"""Analyze this Wi-Fi network scan data and provide security recommendations:

Networks ({len(networks)}):
{json.dumps(net_summary, indent=2)}

Connected clients detected: {client_count}

Current alerts:
{json.dumps(alert_summary, indent=2)}

Provide a concise analysis in JSON format with these exact fields:
- risk_level: "low" | "medium" | "high"
- summary: 1-2 sentence overview of security posture
- recommendations: array of specific actionable security recommendations (2-4 items)
- threat_count: number of security issues identified (integer)"""

    try:
        resp = http_requests.post(
            f'{AI_API_BASE}/chat/completions',
            headers={
                'Authorization': f'Bearer {AI_API_KEY}',
                'Content-Type': 'application/json'
            },
            json={
                'model': AI_MODEL,
                'messages': [{'role': 'user', 'content': prompt}],
                'temperature': 0.3,
                'max_tokens': 800
            },
            timeout=25
        )

        if resp.status_code != 200:
            return jsonify({'error': f'AI analysis failed: {resp.status_code}', 'detail': resp.text}), 500

        result = resp.json()
        content = result['choices'][0]['message']['content']

        content = content.strip()
        if content.startswith('```json'):
            content = content[7:]
        if content.startswith('```'):
            content = content[3:]
        if content.endswith('```'):
            content = content[:-3]
        content = content.strip()

        try:
            parsed = json.loads(content)
            return jsonify({'status': 'success', 'analysis': parsed})
        except json.JSONDecodeError:
            return jsonify({'status': 'success', 'analysis': {'raw': content}})

    except Exception as e:
        return jsonify({'error': f'AI analysis request failed: {str(e)}'}), 500


@app.route('/api/report/summary', methods=['GET'])
@login_required
def report_summary():
    if not state['networks']:
        return jsonify({'summary': {}, 'analysis': []})

    counts = {
        'open': 0,
        'wep': 0,
        'wpa': 0,
        'wpa2': 0,
        'wpa3': 0,
        'unknown': 0
    }
    risk = {'low': 0, 'medium': 0, 'high': 0}
    analysis = []
    for net in state['networks']:
        enc = (net.get('encryption') or 'Unknown').lower()
        if 'wpa3' in enc:
            counts['wpa3'] += 1
        elif 'wpa2' in enc:
            counts['wpa2'] += 1
        elif 'wpa' in enc:
            counts['wpa'] += 1
        elif 'wep' in enc:
            counts['wep'] += 1
        elif 'open' in enc:
            counts['open'] += 1
        else:
            counts['unknown'] += 1

        classification = 'low'
        if enc == 'open' or enc == 'wep':
            classification = 'high'
        elif 'wpa' in enc and 'wpa2' not in enc and 'wpa3' not in enc:
            classification = 'medium'
        risk[classification] += 1

        analysis.append({
            'ssid': net.get('ssid'),
            'bssid': net.get('bssid'),
            'encryption': net.get('encryption'),
            'signal': net.get('signal'),
            'recommendation': 'Upgrade to WPA3 and enable PMF' if classification in ('medium', 'high') else 'Monitor and maintain current settings',
        })

    return jsonify({'summary': {'counts': counts, 'risk': risk}, 'analysis': analysis})


@app.route('/api/export/csv', methods=['GET'])
@login_required
def export_csv():
    lines = ['SSID,BSSID,Channel,Signal,Encryption,Vendor,WPS,PMF,Last Seen']
    for net in state['networks']:
        lines.append(','.join([
            f'"{str(net.get("ssid", ""))}"',
            net.get('bssid', ''),
            str(net.get('channel', '')),
            str(net.get('signal', '')),
            net.get('encryption', ''),
            net.get('vendor', ''),
            str(net.get('wps', False)),
            str(net.get('pmf', False)),
            net.get('last_seen', '')
        ]))
    csv_data = '\n'.join(lines)
    return Response(
        csv_data,
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=wifi_scan_report.csv'}
    )


@app.route('/api/export/json', methods=['GET'])
@login_required
def export_json():
    return jsonify({'networks': state['networks'], 'clients': state['clients'], 'alerts': state['alerts']})


@app.route('/api/2fa/generate', methods=['POST'])
@login_required
def generate_2fa():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'user_not_found'}), 404
    secret = pyotp.random_base32()
    user.totp_secret = secret
    user.totp_enabled = False
    db.session.commit()
    totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name='WiFi Auditor')
    return jsonify({'secret': secret, 'uri': totp_uri})


@app.route('/api/2fa/verify-setup', methods=['POST'])
@login_required
def verify_2fa_setup():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user or not user.totp_secret:
        return jsonify({'error': '2fa_not_initialized'}), 400
    code = request.json.get('code', '')
    totp = pyotp.TOTP(user.totp_secret)
    if totp.verify(code):
        user.totp_enabled = True
        db.session.commit()
        return jsonify({'status': 'enabled'})
    return jsonify({'error': 'invalid_code'}), 400


@app.route('/api/2fa/disable', methods=['POST'])
@login_required
def disable_2fa():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'user_not_found'}), 404
    user.totp_secret = None
    user.totp_enabled = False
    db.session.commit()
    return jsonify({'status': 'disabled'})


@app.route('/api/2fa/status', methods=['GET'])
@login_required
def get_2fa_status():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'enabled': False})
    return jsonify({'enabled': bool(user.totp_enabled), 'email': user.email, 'email_2fa_enabled': bool(user.email_2fa_enabled)})


@app.route('/api/2fa/resend', methods=['POST'])
def resend_otp():
    username = session.get('2fa_user', '')
    if not username:
        return jsonify({'error': 'no_pending_login'}), 400
    user = User.query.filter_by(username=username).first()
    if not user or not user.email:
        return jsonify({'error': 'no_email'}), 400
    code = _send_otp_email(user)
    try:
        email_service.send_login_code(user.email, code, user.username)
        return jsonify({'status': 'sent', 'email': user.email})
    except Exception as e:
        return jsonify({'error': f'email_failed: {str(e)}'}), 500


@app.route('/api/account/email', methods=['POST'])
@login_required
def update_account_email():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'user_not_found'}), 404
    email = (request.json or {}).get('email', '').strip().lower()
    if '@' not in email or '.' not in email:
        return jsonify({'error': 'invalid_email'}), 400
    existing = User.query.filter(User.email == email, User.id != user.id).first()
    if existing:
        return jsonify({'error': 'email_in_use'}), 400
    user.email = email
    db.session.commit()
    return jsonify({'status': 'updated', 'email': email})


@app.route('/api/email/status', methods=['GET'])
@login_required
def email_config_status():
    return jsonify({
        'configured': email_service.is_configured(),
        'sender': email_service.load_config().get('mail_from', '')
    })


@app.route('/api/email/configure', methods=['POST'])
@login_required
def email_configure():
    data = request.json or {}
    email_addr = data.get('smtp_user', '').strip()
    password = data.get('smtp_pass', '').strip()
    if not email_addr or not password:
        return jsonify({'error': 'missing_credentials'}), 400
    try:
        email_service.save_config(email_addr, password)
        return jsonify({'status': 'saved', 'sender': email_addr})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/email/test', methods=['POST'])
@login_required
def email_test():
    data = request.json or {}
    to_email = data.get('to_email', '').strip()
    if not to_email:
        return jsonify({'error': 'missing_to_email'}), 400
    try:
        email_service.send_email(to_email, 'Test from WiFi Security Auditor', '<p>If you received this, Email 2FA is working.</p>')
        return jsonify({'status': 'sent'})
    except Exception as e:
        return jsonify({'error': f'email_failed: {str(e)}'}), 500


@app.route('/api/account/password', methods=['POST'])
@login_required
def change_password():
    username = session.get('username')
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'user_not_found'}), 404
    data = request.json or {}
    current = data.get('current_password', '')
    new_password = data.get('new_password', '')
    if not user.check_password(current):
        return jsonify({'error': 'wrong_current_password'}), 400
    if len(new_password) < 8:
        return jsonify({'error': 'password_too_short'}), 400
    user.set_password(new_password)
    db.session.commit()
    return jsonify({'status': 'changed'})


@app.route('/api/geo/locate', methods=['GET'])
@login_required
def geo_locate():
    public_ip = ''
    geo = {'public_ip': public_ip, 'location': None, 'error': None}

    for ip_service in ['https://api.ipify.org?format=json', 'https://api64.ipify.org?format=json']:
        try:
            resp = http_requests.get(ip_service, timeout=5)
            data = resp.json()
            candidate = data.get('ip', '')
            if candidate:
                public_ip = candidate
                break
        except Exception:
            continue

    if public_ip:
        for geo_service in [
            f'https://ipinfo.io/{public_ip}/json',
            f'https://ipapi.co/{public_ip}/json/'
        ]:
            try:
                loc_resp = http_requests.get(geo_service, timeout=5, headers={'User-Agent': 'curl/8.0'})
                if loc_resp.status_code != 200:
                    continue
                data = loc_resp.json()
                if 'ipinfo' in geo_service:
                    loc_str = data.get('loc', '')
                    if loc_str and ',' in loc_str:
                        lat, lon = loc_str.split(',', 1)
                        geo['location'] = {
                            'ip': public_ip,
                            'city': data.get('city', 'N/A'),
                            'region': data.get('region', 'N/A'),
                            'country': data.get('country', 'N/A'),
                            'latitude': float(lat),
                            'longitude': float(lon),
                            'org': data.get('org', 'N/A'),
                            'timezone': data.get('timezone', 'N/A')
                        }
                        break
                else:
                    if data.get('latitude'):
                        geo['location'] = {
                            'ip': public_ip,
                            'city': data.get('city', 'N/A'),
                            'region': data.get('region', 'N/A'),
                            'country': data.get('country_name', 'N/A'),
                            'latitude': data.get('latitude'),
                            'longitude': data.get('longitude'),
                            'org': data.get('org', 'N/A'),
                            'timezone': data.get('timezone', 'N/A')
                        }
                        break
            except Exception as e:
                geo['error'] = str(e)

    geo['public_ip'] = public_ip
    return jsonify(geo)


@app.route('/api/devices', methods=['GET'])
@login_required
def list_devices():
    devices = Device.query.order_by(Device.last_seen.desc()).all()
    return jsonify({'devices': [d.to_dict() for d in devices]})



def _windows_disconnect_device(client_mac, bssid):
    import threading as _dt
    result = {'method': None, 'success': False, 'message': ''}

    try:
        from scapy.all import Ether, ARP, sendp, conf as _conf
        _conf.verb = 0
        from scapy.arch import get_windows_if_list
        ifaces = get_windows_if_list()

        wifi_npcap_guid = None
        for iface in ifaces:
            nd = (iface.get("name", "") + iface.get("description", "")).lower()
            if "wi-fi" in nd and "npcap" in nd:
                wifi_npcap_guid = iface.get("guid", "")
                break

        if wifi_npcap_guid:
            our_mac = None
            try:
                io = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'], capture_output=True, text=True, timeout=10).stdout
                for line in io.splitlines():
                    s = line.strip()
                    if s.startswith('Physical address') and ':' in s:
                        our_mac = s.split(':', 1)[1].strip().upper().replace('-', ':')
            except Exception:
                pass

            if our_mac:
                target_ip = None
                gateway_ip = None
                gateway_mac = None

                try:
                    from scanner import _get_windows_arp_table
                    arp_table, _ = _get_windows_arp_table()
                    for mac, ip in arp_table.items():
                        if mac == client_mac.upper():
                            target_ip = ip
                        if mac == bssid.upper():
                            gateway_ip = ip
                            gateway_mac = mac
                except Exception:
                    pass

                if not gateway_ip:
                    try:
                        ro = subprocess.run(['netsh', 'interface', 'ip', 'show', 'route'], capture_output=True, text=True, timeout=10).stdout
                        for line in ro.splitlines():
                            if '0.0.0.0/32' in line or 'Default' in line:
                                for p in line.split():
                                    if p.count('.') == 3:
                                        gateway_ip = p
                                        break
                                break
                    except Exception:
                        pass

                if not gateway_mac:
                    try:
                        from scanner import _get_windows_arp_table
                        arp_table, _ = _get_windows_arp_table()
                        for mac, ip in arp_table.items():
                            if ip == gateway_ip:
                                gateway_mac = mac
                                break
                    except Exception:
                        pass

                if not target_ip:
                    target_ip = '0.0.0.0'

                target_mac = client_mac.upper()
                src_mac = our_mac
                gw_mac = gateway_mac if gateway_mac else 'ff:ff:ff:ff:ff:ff'
                gw_ip = gateway_ip if gateway_ip else '0.0.0.0'

                pk1 = Ether(dst=target_mac) / ARP(op=2, hwsrc=src_mac, psrc=gw_ip, hwdst=target_mac, pdst=target_ip if target_ip != '0.0.0.0' else target_mac)
                pk2 = Ether(dst=gw_mac) / ARP(op=2, hwsrc=src_mac, psrc=target_ip if target_ip != '0.0.0.0' else target_mac, hwdst=gw_mac, pdst=gw_ip)
                stop_ev = _dt.Event()

                def _send_loop():
                    end_t = time.time() + 10
                    while time.time() < end_t and not stop_ev.is_set():
                        try:
                            sendp(pk1, iface=wifi_npcap_guid, verbose=False)
                            sendp(pk2, iface=wifi_npcap_guid, verbose=False)
                        except Exception:
                            pass
                        time.sleep(0.5)

                t = _dt.Thread(target=_send_loop, daemon=True)
                t.start()
                t.join(timeout=12)

                result['method'] = 'arp_spoof'
                result['success'] = True
                result['message'] = f'ARP spoofing sent to {client_mac} for 10 seconds'
                return result
    except ImportError:
        pass
    except Exception as e:
        result['message'] = f'ARP spoof unavailable: {str(e)}'

    try:
        iface_name = 'Wi-Fi'
        try:
            io = subprocess.run(['netsh', 'wlan', 'show', 'interfaces'], capture_output=True, text=True, timeout=10).stdout
            for line in io.splitlines():
                s = line.strip()
                if s.startswith('Name') and ':' in s:
                    val = s.split(':', 1)[1].strip()
                    if val:
                        iface_name = val
                        break
        except Exception:
            pass

        fake_mac = '00-00-00-00-00-00'
        subprocess.run(
            ['netsh', 'interface', 'ip', 'add', 'neighbors', iface_name, client_mac.upper().replace(':', '-'), fake_mac],
            capture_output=True, text=True, timeout=10
        )
        result['method'] = 'arp_static'
        result['success'] = True
        result['message'] = f'Static ARP entry added to block {client_mac}'
        return result
    except Exception as e:
        result['message'] = f'Static ARP failed: {str(e)}'

    return result


@app.route('/api/deauth', methods=['POST'])
@login_required
def deauth_device():
    data = request.json or {}
    client_mac = data.get('client_mac', '').strip()
    bssid = data.get('bssid', '').strip()
    if not client_mac or not bssid:
        return jsonify({'error': 'client_mac and bssid required'}), 400

    if platform.system() == 'Linux':
        interface = get_default_interface()
        try:
            subprocess.run(
                ['aireplay-ng', '--deauth', '5', '-a', bssid, '-c', client_mac, interface],
                capture_output=True, text=True, timeout=15
            )
            return jsonify({'status': 'deauth_sent', 'client_mac': client_mac, 'bssid': bssid})
        except FileNotFoundError:
            return jsonify({'error': 'aireplay-ng not found. Install aircrack-ng.'}), 500
        except subprocess.TimeoutExpired:
            return jsonify({'error': 'Deauth timed out'}), 500
        except Exception as e:
            return jsonify({'error': str(e)}), 500

    result = _windows_disconnect_device(client_mac, bssid)
    if result['success']:
        return jsonify({'status': 'disconnect_sent', 'client_mac': client_mac, 'bssid': bssid, 'method': result['method'], 'message': result['message']})
    return jsonify({'error': 'Could not disconnect device. Install Npcap with "WinPcap API-compatible Mode" enabled and restart. Message: ' + result['message']}), 400


@app.route('/api/devices/track', methods=['POST'])
@login_required
def track_devices():
    interface = get_default_interface()
    clients = state.get('clients', {})
    networks = state.get('networks', [])

    mac_to_ip = {}
    if platform.system() == 'Windows':
        try:
            from scanner import _get_windows_arp_table
            arp_table, _ = _get_windows_arp_table()
            mac_to_ip = arp_table
        except Exception:
            pass

    network_map = {}
    for net in networks:
        bssid = net.get('bssid', '').upper()
        if bssid:
            network_map[bssid] = net
    tracked = 0
    now = datetime.utcnow()
    for bssid, macs in clients.items():
        net_info = network_map.get(bssid.upper(), {})
        for mac in macs:
            normalized = Device.normalize_mac(mac)
            if not normalized:
                continue
            ip_address = mac_to_ip.get(normalized)
            existing = Device.query.filter_by(mac_address=normalized).first()
            vendor = vendor_from_bssid(normalized)
            hostname = existing.hostname if existing else None
            if not hostname and ip_address:
                try:
                    hostname = socket.gethostbyaddr(ip_address)[0]
                except Exception:
                    hostname = None
            if existing:
                existing.last_seen = now
                existing.bssid = bssid
                if ip_address:
                    existing.ip_address = ip_address
                if hostname:
                    existing.hostname = hostname
                if net_info.get('signal'):
                    existing.signal_strength = net_info['signal']
            else:
                device = Device(
                    mac_address=normalized,
                    vendor=vendor,
                    ip_address=ip_address,
                    hostname=hostname,
                    bssid=bssid,
                    signal_strength=net_info.get('signal'),
                    first_seen=now,
                    last_seen=now
                )
                db.session.add(device)
            tracked += 1
    db.session.commit()
    return jsonify({'status': 'ok', 'tracked': tracked})


@app.route('/api/devices/clear', methods=['POST'])
@login_required
def clear_devices():
    Device.query.delete()
    db.session.commit()
    return jsonify({'status': 'cleared'})


@app.route('/api/history/networks', methods=['GET'])
@login_required
def history_networks():
    records = NetworkRecord.query.order_by(NetworkRecord.last_seen.desc()).all()
    return jsonify({'networks': [r.to_dict() for r in records]})


@app.route('/api/history/sessions', methods=['GET'])
@login_required
def history_sessions():
    sessions = ScanSession.query.order_by(ScanSession.started_at.desc()).all()
    return jsonify({'sessions': [s.to_dict() for s in sessions]})


@app.route('/api/history/clear', methods=['POST'])
@login_required
def history_clear():
    NetworkRecord.query.delete()
    ScanSession.query.delete()
    db.session.commit()
    return jsonify({'status': 'cleared'})


@app.route('/api/capture/start', methods=['POST'])
@login_required
def capture_start():
    global capture_process
    interface = get_default_interface()
    with capture_lock:
        if is_process_running(capture_process):
            return jsonify({'status': 'already_running'}), 400

        filename = get_capture_filename()
        if platform.system() == 'Windows':
            try:
                _start_windows_capture(filename.with_suffix('.etl'))
            except FileNotFoundError:
                return jsonify({'error': 'pktmon_not_found', 'message': 'pktmon is not available on this Windows build'}), 500
            except Exception as exc:
                msg = str(exc)
                if 'denied' in msg.lower() or 'access' in msg.lower():
                    return jsonify({'error': 'admin_required', 'message': 'Packet capture on Windows requires running the server as Administrator (pktmon)'}), 403
                return jsonify({'error': str(exc)}), 500
            capture_process = object()
            capture_id = str(uuid.uuid4())
            state['captures'].append({
                'capture_id': capture_id,
                'file': filename.with_suffix('.etl').name,
                'path': str(filename.with_suffix('.etl')),
                'interface': interface,
                'started_at': datetime.utcnow().isoformat() + 'Z',
                'status': 'capturing',
                'platform': 'windows'
            })
            return jsonify({'status': 'capturing', 'capture_id': capture_id})

        command = ['tcpdump', '-i', interface, '-w', str(filename.with_suffix('.pcap'))]
        try:
            capture_process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            capture_id = str(uuid.uuid4())
            state['captures'].append({
                'capture_id': capture_id,
                'file': filename.with_suffix('.pcap').name,
                'path': str(filename.with_suffix('.pcap')),
                'interface': interface,
                'started_at': datetime.utcnow().isoformat() + 'Z',
                'status': 'capturing',
                'platform': 'linux'
            })
            return jsonify({'status': 'capturing', 'capture_id': capture_id})
        except FileNotFoundError:
            return jsonify({'error': 'tcpdump_not_found'}), 500
        except Exception as exc:
            return jsonify({'error': str(exc)}), 500


@app.route('/api/capture/stop', methods=['POST'])
@login_required
def capture_stop():
    global capture_process
    with capture_lock:
        if not state['captures'] or state['captures'][-1]['status'] != 'capturing':
            return jsonify({'status': 'not_running'}), 400

        current = state['captures'][-1]
        if current.get('platform') == 'windows':
            try:
                etl_path = pathlib.Path(current['path'])
                pcap_path = _stop_windows_capture(etl_path)
            except Exception as exc:
                return jsonify({'error': str(exc)}), 500
            current['status'] = 'completed'
            current['stopped_at'] = datetime.utcnow().isoformat() + 'Z'
            current['file'] = pcap_path.name
            current['path'] = str(pcap_path)
            capture_process = None
            return jsonify({'status': 'stopped', 'file': pcap_path.name})

        if not is_process_running(capture_process):
            return jsonify({'status': 'not_running'}), 400
        capture_process.terminate()
        capture_process.wait(timeout=10)
        capture_process = None
        current['status'] = 'completed'
        current['stopped_at'] = datetime.utcnow().isoformat() + 'Z'
        return jsonify({'status': 'stopped'})


@app.route('/api/capture/status', methods=['GET'])
@login_required
def capture_status():
    active = any(c.get('status') == 'capturing' for c in state['captures'])
    return jsonify({
        'running': active,
        'captures': state['captures']
    })


@app.route('/api/capture/download/<capture_id>', methods=['GET'])
@login_required
def capture_download(capture_id):
    for c in state['captures']:
        if c.get('capture_id') == capture_id and c.get('status') == 'completed':
            try:
                file_path = pathlib.Path(c['path'])
            except (KeyError, TypeError):
                continue
            if not file_path.exists() or not file_path.is_file():
                return jsonify({'error': 'capture_file_missing'}), 404
            return send_file(file_path, as_attachment=True, download_name=file_path.name)
    return jsonify({'error': 'capture_not_found'}), 404


@app.route('/api/system/info', methods=['GET'])
@login_required
def system_info():
    state['system']['networks_cached'] = len(state['networks'])
    state['system']['capture_count'] = len(state['captures'])
    return jsonify(state['system'])


@socketio.on('connect')
def socket_connect():
    emit('auth_status', {'status': 'connected'})


@socketio.on('join_scan')
def socket_join_scan(data):
    emit('scan_update', {
        'networks': state['networks'],
        'clients': state['clients'],
        'alerts': state['alerts']
    }, broadcast=True)


def scan_worker():
    interface = get_default_interface()
    consecutive_errors = 0
    while True:
        with state_lock:
            if not state['scan_running']:
                break

        try:
            networks = scan_networks(interface=interface)
            clients = get_clients(interface=interface)
            alerts = analyze_alerts(networks)

            with state_lock:
                state['networks'] = networks
                state['clients'] = clients
                state['alerts'] = alerts
                state['system']['networks_cached'] = len(networks)
                state['scan_message'] = f'Active scan: {len(networks)} networks, {sum(len(v) for v in clients.values())} clients'
                consecutive_errors = 0

            with app.app_context():
                try:
                    _auto_track_devices()
                except Exception:
                    pass

            socketio.emit('scan_update', {
                'networks': networks,
                'clients': clients,
                'alerts': alerts,
                'scan_running': True,
                'scan_message': state['scan_message']
            })
        except Exception as e:
            consecutive_errors += 1
            err_msg = f'Scan error: {str(e)}'
            with state_lock:
                state['scan_message'] = err_msg
            socketio.emit('scan_update', {
                'networks': state['networks'],
                'clients': state['clients'],
                'alerts': state['alerts'],
                'scan_running': True,
                'scan_message': err_msg
            })
            if consecutive_errors >= 5:
                with state_lock:
                    state['scan_running'] = False
                    state['scan_message'] = 'Scan stopped due to repeated errors'
                socketio.emit('scan_update', {
                    'networks': state['networks'],
                    'clients': state['clients'],
                    'alerts': state['alerts'],
                    'scan_running': False,
                    'scan_message': 'Scan stopped due to repeated errors'
                })
                break

        time.sleep(5)


def _auto_track_devices():
    clients = state.get('clients', {})
    networks = state.get('networks', [])

    now = datetime.utcnow()
    for net in networks:
        bssid = (net.get('bssid') or '').upper()
        if not bssid:
            continue
        existing_net = NetworkRecord.query.filter_by(bssid=bssid).first()
        if existing_net:
            existing_net.last_seen = now
            existing_net.scan_count = (existing_net.scan_count or 0) + 1
            existing_net.signal = net.get('signal', existing_net.signal)
            existing_net.channel = net.get('channel', existing_net.channel)
            existing_net.encryption = net.get('encryption', existing_net.encryption)
            existing_net.ssid = net.get('ssid', existing_net.ssid)
        else:
            db.session.add(NetworkRecord(
                ssid=net.get('ssid'),
                bssid=bssid,
                channel=net.get('channel'),
                signal=net.get('signal'),
                encryption=net.get('encryption'),
                vendor=vendor_from_bssid(bssid),
                wps=bool(net.get('wps')),
                pmf=bool(net.get('pmf')),
                first_seen=now,
                last_seen=now,
                scan_count=1
            ))

    mac_to_ip = {}
    if platform.system() == 'Windows':
        try:
            from scanner import _get_windows_arp_table
            arp_table, _ = _get_windows_arp_table()
            mac_to_ip = arp_table
        except Exception:
            pass

    network_map = {}
    for net in networks:
        bssid = net.get('bssid', '').upper()
        if bssid:
            network_map[bssid] = net
    now = datetime.utcnow()
    for bssid, macs in clients.items():
        net_info = network_map.get(bssid.upper(), {})
        for mac in macs:
            normalized = Device.normalize_mac(mac)
            if not normalized:
                continue
            ip_address = mac_to_ip.get(normalized)
            existing = Device.query.filter_by(mac_address=normalized).first()
            vendor = vendor_from_bssid(normalized)
            hostname = existing.hostname if existing else None
            if not hostname and ip_address:
                try:
                    hostname = socket.gethostbyaddr(ip_address)[0]
                except Exception:
                    hostname = None
            if existing:
                existing.last_seen = now
                if ip_address:
                    existing.ip_address = ip_address
                if hostname:
                    existing.hostname = hostname
                if net_info.get('signal'):
                    existing.signal_strength = net_info['signal']
            else:
                device = Device(
                    mac_address=normalized,
                    vendor=vendor,
                    ip_address=ip_address,
                    hostname=hostname,
                    bssid=bssid,
                    signal_strength=net_info.get('signal'),
                    first_seen=now,
                    last_seen=now
                )
                db.session.add(device)
    db.session.commit()


def start_scan_thread():
    global scan_thread
    scan_thread = threading.Thread(target=scan_worker, daemon=True)
    scan_thread.start()


if __name__ == '__main__':
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    socketio.run(app, host='0.0.0.0', port=5000, debug=debug_mode, use_reloader=False, allow_unsafe_werkzeug=True)
