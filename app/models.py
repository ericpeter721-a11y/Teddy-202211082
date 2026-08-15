import re
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=True)
    password_hash = db.Column(db.String(256), nullable=False)
    totp_secret = db.Column(db.String(32), nullable=True)
    totp_enabled = db.Column(db.Boolean, default=False)
    email_2fa_enabled = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'totp_enabled': self.totp_enabled,
            'email_2fa_enabled': self.email_2fa_enabled,
            'created_at': self.created_at.isoformat()
        }


class EmailCode(db.Model):
    __tablename__ = 'email_codes'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=False, index=True)
    email = db.Column(db.String(255), nullable=False)
    code = db.Column(db.String(10), nullable=False)
    purpose = db.Column(db.String(32), default='login')
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used = db.Column(db.Boolean, default=False)

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'email': self.email,
            'purpose': self.purpose,
            'created_at': self.created_at.isoformat(),
            'expires_at': self.expires_at.isoformat(),
            'used': self.used
        }


class Device(db.Model):
    __tablename__ = 'devices'
    id = db.Column(db.Integer, primary_key=True)
    mac_address = db.Column(db.String(17), nullable=False)
    vendor = db.Column(db.String(100), default='Unknown')
    ip_address = db.Column(db.String(45), nullable=True)
    hostname = db.Column(db.String(255), nullable=True)
    signal_strength = db.Column(db.Integer, nullable=True)
    bssid = db.Column(db.String(17), nullable=True)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)

    @staticmethod
    def normalize_mac(mac):
        if not mac:
            return None
        mac = mac.upper().replace('-', ':')
        parts = mac.split(':')
        if len(parts) == 6 and all(len(p) == 2 for p in parts):
            return mac
        return None

    def to_dict(self):
        return {
            'id': self.id,
            'mac_address': self.mac_address,
            'vendor': self.vendor,
            'ip_address': self.ip_address,
            'hostname': self.hostname,
            'signal_strength': self.signal_strength,
            'bssid': self.bssid,
            'first_seen': self.first_seen.isoformat() if self.first_seen else None,
            'last_seen': self.last_seen.isoformat() if self.last_seen else None
        }


class NetworkRecord(db.Model):
    __tablename__ = 'network_records'
    id = db.Column(db.Integer, primary_key=True)
    ssid = db.Column(db.String(255), nullable=True)
    bssid = db.Column(db.String(17), nullable=False, index=True, unique=True)
    channel = db.Column(db.Integer, nullable=True)
    signal = db.Column(db.Integer, nullable=True)
    encryption = db.Column(db.String(32), nullable=True)
    vendor = db.Column(db.String(100), default='Unknown')
    wps = db.Column(db.Boolean, default=False)
    pmf = db.Column(db.Boolean, default=False)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    scan_count = db.Column(db.Integer, default=1)

    def to_dict(self):
        return {
            'id': self.id,
            'ssid': self.ssid,
            'bssid': self.bssid,
            'channel': self.channel,
            'signal': self.signal,
            'encryption': self.encryption,
            'vendor': self.vendor,
            'wps': self.wps,
            'pmf': self.pmf,
            'first_seen': self.first_seen.isoformat() if self.first_seen else None,
            'last_seen': self.last_seen.isoformat() if self.last_seen else None,
            'scan_count': self.scan_count
        }


class ScanSession(db.Model):
    __tablename__ = 'scan_sessions'
    id = db.Column(db.Integer, primary_key=True)
    started_at = db.Column(db.DateTime, default=datetime.utcnow)
    stopped_at = db.Column(db.DateTime, nullable=True)
    networks_found = db.Column(db.Integer, default=0)
    clients_found = db.Column(db.Integer, default=0)
    ran_for_seconds = db.Column(db.Integer, default=0)

    def to_dict(self):
        return {
            'id': self.id,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'stopped_at': self.stopped_at.isoformat() if self.stopped_at else None,
            'networks_found': self.networks_found,
            'clients_found': self.clients_found,
            'ran_for_seconds': self.ran_for_seconds
        }


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    username = db.Column(db.String(80), nullable=True)
    user_id = db.Column(db.Integer, nullable=True)
    action = db.Column(db.String(64), nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    details = db.Column(db.String(255), nullable=True)

    def to_dict(self):
        return {
            'id': self.id,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'username': self.username,
            'user_id': self.user_id,
            'action': self.action,
            'ip_address': self.ip_address,
            'details': self.details
        }


class AiChatHistory(db.Model):
    __tablename__ = 'ai_chat_history'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), nullable=True)
    sender = db.Column(db.String(20), nullable=False)
    message = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'sender': self.sender,
            'message': self.message,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None
        }


