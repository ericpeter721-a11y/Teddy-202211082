import pytest
import sys
import pathlib

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent / 'app'
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scanner import vendor_from_bssid, evaluate_network_risk, analyze_alerts


def test_vendor_from_bssid():
    assert vendor_from_bssid('00:11:22:33:44:55') == 'Cisco'
    assert vendor_from_bssid('A0:36:9F:00:11:22') == 'Apple'
    assert vendor_from_bssid('FF:FF:FF:FF:FF:FF') == 'Unknown'
    assert vendor_from_bssid(None) == 'Unknown'


def test_evaluate_network_risk_open():
    net = {
        'ssid': 'Free-Public-WiFi',
        'bssid': '00:11:22:33:44:55',
        'encryption': 'Open',
        'wps': True,
        'pmf': False
    }
    risk = evaluate_network_risk(net)
    assert risk['score'] >= 60
    assert risk['tier'] in ('HIGH', 'CRITICAL')
    assert any('Unencrypted' in v for v in risk['vulnerabilities'])
    assert any('WPS' in v for v in risk['vulnerabilities'])


def test_evaluate_network_risk_wpa3():
    net = {
        'ssid': 'SecureEnterprise',
        'bssid': 'AA:BB:CC:DD:EE:FF',
        'encryption': 'WPA3 Personal',
        'wps': False,
        'pmf': True
    }
    risk = evaluate_network_risk(net)
    assert risk['score'] == 0
    assert risk['tier'] == 'SAFE'
    assert len(risk['vulnerabilities']) == 0


def test_rogue_ap_detection():
    net1 = {'ssid': 'CompanyNet', 'bssid': '11:22:33:44:55:66', 'encryption': 'WPA2'}
    net2 = {'ssid': 'CompanyNet', 'bssid': 'AA:BB:CC:DD:EE:FF', 'encryption': 'Open'}
    all_nets = [net1, net2]

    risk1 = evaluate_network_risk(net1, all_networks=all_nets)
    assert any('Rogue AP' in v for v in risk1['vulnerabilities'])


def test_analyze_alerts():
    networks = [
        {'ssid': 'OpenNet', 'bssid': '11:22:33:44:55:66', 'encryption': 'Open', 'wps': True, 'pmf': False},
        {'ssid': 'SafeNet', 'bssid': '99:88:77:66:55:44', 'encryption': 'WPA3', 'wps': False, 'pmf': True}
    ]
    alerts = analyze_alerts(networks)
    assert len(alerts) >= 1
    assert any('OpenNet' in a['message'] for a in alerts)
