import json
import os
import pathlib
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

ROOT_DIR = pathlib.Path(__file__).resolve().parent
IS_VERCEL = os.environ.get('VERCEL') == '1' or os.environ.get('VERCEL_ENV') is not None or os.environ.get('NOW_REGION') is not None
if IS_VERCEL:
    CONFIG_FILE = pathlib.Path('/tmp') / 'mail_config.json'
else:
    CONFIG_FILE = ROOT_DIR / 'data' / 'mail_config.json'

DEFAULTS = {
    'smtp_host': 'smtp.gmail.com',
    'smtp_port': 587,
    'smtp_user': '',
    'smtp_pass': '',
    'mail_from': '',
    'use_tls': True,
}

_loaded = None


def load_config(force=False):
    global _loaded
    if _loaded is not None and not force:
        return _loaded
    cfg = dict(DEFAULTS)
    try:
        if CONFIG_FILE.exists():
            saved = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
            cfg.update({k: v for k, v in saved.items() if k in DEFAULTS})
    except Exception:
        pass
    cfg['smtp_user'] = os.environ.get('SMTP_USER', cfg['smtp_user'])
    cfg['smtp_pass'] = os.environ.get('SMTP_PASS', cfg['smtp_pass'])
    cfg['mail_from'] = os.environ.get('MAIL_FROM', cfg['mail_from'])
    _loaded = cfg
    return cfg


def save_config(user, password):
    cfg = load_config()
    cfg['smtp_user'] = user
    cfg['smtp_pass'] = password
    cfg['mail_from'] = user or cfg['mail_from']
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps({
        'smtp_host': cfg['smtp_host'],
        'smtp_port': cfg['smtp_port'],
        'smtp_user': cfg['smtp_user'],
        'smtp_pass': cfg['smtp_pass'],
        'mail_from': cfg['mail_from'],
        'use_tls': cfg['use_tls'],
    }, indent=2), encoding='utf-8')
    _loaded = None


def is_configured():
    cfg = load_config()
    return bool(cfg['smtp_user'] and cfg['smtp_pass'])


def send_email(to_address, subject, html_body, text_body=None):
    cfg = load_config()
    if not cfg['smtp_user'] or not cfg['smtp_pass']:
        raise RuntimeError('SMTP not configured. Set your email credentials in Settings > Email.')
    from_addr = cfg['mail_from'] or cfg['smtp_user']

    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = from_addr
    msg['To'] = to_address
    msg.attach(MIMEText(text_body or 'Please view this message in an HTML-capable client.', 'plain'))
    msg.attach(MIMEText(html_body, 'html'))

    if cfg['use_tls']:
        server = smtplib.SMTP(cfg['smtp_host'], int(cfg['smtp_port'] or 587), timeout=20)
        server.ehlo()
        server.starttls()
    else:
        server = smtplib.SMTP_SSL(cfg['smtp_host'], int(cfg['smtp_port'] or 465), timeout=20)
    try:
        server.login(cfg['smtp_user'], cfg['smtp_pass'])
        server.sendmail(from_addr, [to_address], msg.as_string())
    finally:
        server.quit()
    return True


def send_login_code(email, code, username):
    html = f"""<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #223;border-radius:10px;background:#0e0e16;color:#eee">
        <h2 style="color:#44aaff;margin-top:0">WiFi Security Auditor</h2>
        <p>Hello <b>{username}</b>,</p>
        <p>A login was requested for your account. Use the code below to finish signing in. It expires in <b>5 minutes</b>.</p>
        <div style="font-size:32px;letter-spacing:8px;font-weight:bold;color:#00ff88;padding:12px;background:#11111c;border-radius:8px;text-align:center">{code}</div>
        <p style="color:#667;font-size:12px;margin-top:18px">If you did not attempt to log in, change your password and ignore this email.</p>
    </div>"""
    return send_email(email, 'Your login code - WiFi Security Auditor', html)


def send_welcome_email(email, username):
    html = f"""<div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #223;border-radius:10px;background:#0e0e16;color:#eee">
        <h2 style="color:#44aaff;margin-top:0">Welcome, {username}!</h2>
        <p>Your account has been created on <b>WiFi Security Auditor</b>.</p>
        <p>You can now log in at the audit web UI with your username and password. A one-time login code will be emailed to you on every sign-in.</p>
        <p style="color:#667;font-size:12px;margin-top:18px">Authorized use only. All activity is logged.</p>
    </div>"""
    return send_email(email, 'Your new account - WiFi Security Auditor', html)