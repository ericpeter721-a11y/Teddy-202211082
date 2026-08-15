import pytest
import sys
import pathlib

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent / 'app'
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from models import User, Device, NetworkRecord, AuditLog


def test_user_password_hashing():
    user = User(username='testadmin', email='test@example.com')
    user.set_password('SecretPass123!')
    assert user.password_hash != 'SecretPass123!'
    assert user.check_password('SecretPass123!') is True
    assert user.check_password('WrongPass') is False


def test_device_mac_normalization():
    assert Device.normalize_mac('00-11-22-33-44-55') == '00:11:22:33:44:55'
    assert Device.normalize_mac('aa:bb:cc:dd:ee:ff') == 'AA:BB:CC:DD:EE:FF'
    assert Device.normalize_mac('invalid-mac') is None
    assert Device.normalize_mac(None) is None


def test_network_record_to_dict():
    record = NetworkRecord(
        ssid='TestSSID',
        bssid='00:11:22:33:44:55',
        channel=6,
        signal=-65,
        encryption='WPA2',
        vendor='Cisco',
        wps=False,
        pmf=True
    )
    d = record.to_dict()
    assert d['ssid'] == 'TestSSID'
    assert d['bssid'] == '00:11:22:33:44:55'
    assert d['channel'] == 6
    assert d['signal'] == -65
    assert d['encryption'] == 'WPA2'
    assert d['wps'] is False
    assert d['pmf'] is True


def test_audit_log_to_dict():
    log = AuditLog(
        username='auditor',
        user_id=1,
        action='TEST_ACTION',
        ip_address='127.0.0.1',
        details='Test log entry'
    )
    d = log.to_dict()
    assert d['username'] == 'auditor'
    assert d['action'] == 'TEST_ACTION'
    assert d['ip_address'] == '127.0.0.1'
    assert d['details'] == 'Test log entry'
