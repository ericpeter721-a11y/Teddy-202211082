import os
import platform
import re
import shlex
import subprocess
from datetime import datetime

OUI_VENDOR = {
    '00:11:22': 'Cisco',
    '66:77:88': 'Netgear',
    'CC:DD:EE': 'TP-Link',
    'F4:EC:38': 'MediaTek',
    'A0:36:9F': 'Apple',
    '18:74:2E': 'NETGEAR',
    '00:14:BF': 'Cisco',
    '00:1A:A1': 'Cisco',
    '00:1B:D4': 'Cisco',
    '00:1C:0E': 'Cisco',
    '00:1D:7E': 'Cisco',
    '00:1E:13': 'Cisco',
    '00:1E:79': 'Cisco',
    '00:1E:BA': 'Cisco',
    '00:1F:26': 'Cisco',
    '00:1F:9E': 'Cisco',
    '00:21:1C': 'Cisco',
    '00:21:55': 'Cisco',
    '00:21:D8': 'Cisco',
    '00:22:6B': 'Cisco',
    '00:23:5E': 'Cisco',
    '00:24:14': 'Cisco',
    '00:3F:AC': 'Cisco',
    '0C:37:DC': 'Huawei',
    '10:8C:CF': 'Huawei',
    '14:14:4B': 'Huawei',
    '18:81:0E': 'Huawei',
    '20:17:F9': 'Huawei',
    '3C:F5:91': 'Huawei',
    '58:69:6C': 'Huawei',
    '60:FA:CD': 'Huawei',
    '64:16:66': 'Huawei',
    '88:25:2C': 'Huawei',
    '90:97:D5': 'Huawei',
    '94:79:2A': 'Huawei',
    '9C:37:F4': 'Huawei',
    'B0:AA:36': 'Huawei',
    'C0:74:AD': 'Huawei',
    'D4:6A:91': 'Huawei',
    'E0:D5:5E': 'Huawei',
    'F0:2F:74': 'Huawei',
    '48:D8:55': 'Linksys',
    '58:6D:8F': 'Linksys',
    '68:7F:74': 'Linksys',
    '84:4A:D8': 'Linksys',
    'A8:79:B3': 'Linksys',
    'AC:84:C6': 'Linksys',
    'B0:48:7A': 'Linksys',
    'C0:56:E3': 'Linksys',
    'E0:46:9A': 'Linksys',
    'E8:FC:AF': 'Linksys',
    'F8:17:F2': 'Linksys',
    '00:23:69': 'Intel',
    '00:24:D7': 'Intel',
    '00:26:C6': 'Intel',
    '00:27:13': 'Intel',
    '14:C2:13': 'Intel',
    '18:83:BF': 'Intel',
    '1C:1B:68': 'Intel',
    '20:68:7D': 'Intel',
    '24:F6:77': 'Intel',
    '34:02:86': 'Intel',
    '3C:46:D8': 'Intel',
    '44:6D:57': 'Intel',
    '4C:8B:30': 'Intel',
    '5C:E0:C5': 'Intel',
    '64:5A:04': 'Intel',
    '6C:88:14': 'Intel',
    '6C:9B:02': 'Intel',
    '70:5A:0F': 'Intel',
    '74:75:4E': 'Intel',
    '78:52:1A': 'Intel',
    '88:B1:11': 'Intel',
    '8C:1D:96': 'Intel',
    '90:48:9A': 'Intel',
    '94:C6:91': 'Intel',
    '98:90:96': 'Intel',
    'B4:96:91': 'Intel',
    'BC:77:37': 'Intel',
    'C4:19:F1': 'Intel',
    'C8:21:58': 'Intel',
    'D0:DF:9A': 'Intel',
    'D4:6E:0E': 'Intel',
    'D8:5D:E2': 'Intel',
    'E0:2A:82': 'Intel',
    'E4:70:B8': 'Intel',
    'E8:39:35': 'Intel',
    'F0:76:1C': 'Intel',
    'F4:8C:50': 'Intel',
    'F8:16:54': 'Intel',
    '00:23:DF': 'Samsung',
    '00:24:8C': 'Samsung',
    '04:4B:ED': 'Samsung',
    '08:FC:88': 'Samsung',
    '0C:1D:AF': 'Samsung',
    '0C:5B:8F': 'Samsung',
    '10:B7:13': 'Samsung',
    '14:63:3B': 'Samsung',
    '14:AE:31': 'Samsung',
    '18:59:16': 'Samsung',
    '20:67:7C': 'Samsung',
    '24:0A:64': 'Samsung',
    '24:4B:FE': 'Samsung',
    '28:98:7B': 'Samsung',
    '2C:BE:08': 'Samsung',
    '30:68:8C': 'Samsung',
    '34:82:C5': 'Samsung',
    '38:10:D5': 'Samsung',
    '3C:8C:F8': 'Samsung',
    '44:2B:9E': 'Samsung',
    '48:5F:99': 'Samsung',
    '4C:0B:3A': 'Samsung',
    '50:2B:73': 'Samsung',
    '54:7C:69': 'Samsung',
    '58:A0:23': 'Samsung',
    '5C:49:7D': 'Samsung',
    '60:A4:4C': 'Samsung',
    '64:6B:F0': 'Samsung',
    '68:3E:34': 'Samsung',
    '6C:2E:85': 'Samsung',
    '70:E4:22': 'Samsung',
    '74:04:D3': 'Samsung',
    '78:5C:6B': 'Samsung',
    '7C:11:CB': 'Samsung',
    '84:5C:F3': 'Samsung',
    '88:45:63': 'Samsung',
    '8C:85:90': 'Samsung',
    '90:17:AC': 'Samsung',
    '94:57:A5': 'Samsung',
    '98:2B:4F': 'Samsung',
    '9C:2E:A1': 'Samsung',
    'A0:8C:FD': 'Samsung',
    'AC:5F:3E': 'Samsung',
    'B0:75:D5': 'Samsung',
    'B4:CF:DB': 'Samsung',
    'B8:7C:6B': 'Samsung',
    'BC:72:B1': 'Samsung',
    'C0:54:12': 'Samsung',
    'C4:BD:E5': 'Samsung',
    'C8:94:02': 'Samsung',
    'CC:51:27': 'Samsung',
    'D0:31:9C': 'Samsung',
    'D4:67:1E': 'Samsung',
    'D8:BB:2C': 'Samsung',
    'DC:0C:2D': 'Samsung',
    'E0:67:1B': 'Samsung',
    'E4:7C:F9': 'Samsung',
    'E8:50:8B': 'Samsung',
    'EC:21:E5': 'Samsung',
    'F0:0D:BA': 'Samsung',
    'F4:0F:24': 'Samsung',
    'F8:0D:F0': 'Samsung',
    'FC:5B:26': 'Samsung',
    '00:1E:06': 'Xiaomi',
    '04:CF:8C': 'Xiaomi',
    '08:6A:0A': 'Xiaomi',
    '0C:4C:39': 'Xiaomi',
    '10:78:D2': 'Xiaomi',
    '18:2F:AE': 'Xiaomi',
    '20:1B:2E': 'Xiaomi',
    '24:16:6D': 'Xiaomi',
    '28:D2:44': 'Xiaomi',
    '2C:F0:A2': 'Xiaomi',
    '30:7B:B8': 'Xiaomi',
    '34:9B:FB': 'Xiaomi',
    '38:F0:5D': 'Xiaomi',
    '40:BB:9F': 'Xiaomi',
    '44:BB:0E': 'Xiaomi',
    '48:02:5A': 'Xiaomi',
    '4C:AF:5E': 'Xiaomi',
    '50:57:9C': 'Xiaomi',
    '54:60:09': 'Xiaomi',
    '58:39:BC': 'Xiaomi',
    '5C:02:72': 'Xiaomi',
    '60:B9:9C': 'Xiaomi',
    '64:4B:F0': 'Xiaomi',
    '68:DB:F5': 'Xiaomi',
    '6C:0E:0D': 'Xiaomi',
    '70:23:28': 'Xiaomi',
    '74:98:6A': 'Xiaomi',
    '78:8C:B5': 'Xiaomi',
    '7C:8B:CA': 'Xiaomi',
    '80:AD:16': 'Xiaomi',
    '84:DD:20': 'Xiaomi',
    '88:D7:F6': 'Xiaomi',
    '8C:56:C5': 'Xiaomi',
    '90:18:AE': 'Xiaomi',
    '94:DB:DA': 'Xiaomi',
    '98:C5:8A': 'Xiaomi',
    '9C:A2:F4': 'Xiaomi',
    'A0:07:98': 'Xiaomi',
    'A4:CF:12': 'Xiaomi',
    'A8:C8:3A': 'Xiaomi',
    'AC:BC:32': 'Xiaomi',
    'B0:4E:26': 'Xiaomi',
    'B4:1C:5F': 'Xiaomi',
    'B8:7C:6F': 'Xiaomi',
    'BC:DD:C2': 'Xiaomi',
    'C0:27:B9': 'Xiaomi',
    'C4:65:37': 'Xiaomi',
    'C8:5A:96': 'Xiaomi',
    'CC:3D:AF': 'Xiaomi',
    'D0:4D:2C': 'Xiaomi',
    'D4:9D:8F': 'Xiaomi',
    'D8:0B:9A': 'Xiaomi',
    'DC:64:38': 'Xiaomi',
    'E0:AC:CB': 'Xiaomi',
    'E4:8B:7F': 'Xiaomi',
    'E8:B2:00': 'Xiaomi',
    'EC:0E:C4': 'Xiaomi',
    'F0:49:02': 'Xiaomi',
    'F4:6B:8C': 'Xiaomi',
    'F8:1B:47': 'Xiaomi',
    'FC:3F:AB': 'Xiaomi',
    '00:03:93': 'Apple',
    '00:17:F2': 'Apple',
    '00:1B:63': 'Apple',
    '00:1E:C2': 'Apple',
    '00:1F:5B': 'Apple',
    '00:1F:F3': 'Apple',
    '00:21:E9': 'Apple',
    '00:22:41': 'Apple',
    '00:23:32': 'Apple',
    '00:23:6C': 'Apple',
    '00:23:DF': 'Apple',
    '00:24:36': 'Apple',
    '00:25:00': 'Apple',
    '00:25:4B': 'Apple',
    '00:25:BC': 'Apple',
    '00:26:08': 'Apple',
    '00:26:4A': 'Apple',
    '00:26:B0': 'Apple',
    '00:27:0A': 'Apple',
    '00:27:64': 'Apple',
    '04:1E:64': 'Apple',
    '04:26:65': 'Apple',
    '04:2E:04': 'Apple',
    '04:61:38': 'Apple',
    '04:7B:CB': 'Apple',
    '08:66:98': 'Apple',
    '08:74:02': 'Apple',
    '08:F0:9F': 'Apple',
    '0C:10:8B': 'Apple',
    '0C:15:39': 'Apple',
    '0C:30:21': 'Apple',
    '0C:3E:AD': 'Apple',
    '0C:74:C2': 'Apple',
    '0C:7D:5C': 'Apple',
    '10:40:F3': 'Apple',
    '10:50:72': 'Apple',
    '10:9A:DD': 'Apple',
    '10:C2:6C': 'Apple',
    '10:DD:B1': 'Apple',
    '14:10:9F': 'Apple',
    '14:4F:8A': 'Apple',
    '14:7D:DA': 'Apple',
    '14:99:E2': 'Apple',
    '14:CD:1C': 'Apple',
    '18:0A:14': 'Apple',
    '18:1E:78': 'Apple',
    '18:34:51': 'Apple',
    '18:4E:94': 'Apple',
    '18:5F:54': 'Apple',
    '18:65:90': 'Apple',
    '18:6F:2B': 'Apple',
    '1C:1B:B5': 'Apple',
    '1C:36:BB': 'Apple',
    '1C:6B:C7': 'Apple',
    '1C:9B:ED': 'Apple',
    '1C:C6:3C': 'Apple',
    '20:0C:24': 'Apple',
    '20:5C:44': 'Apple',
    '20:7C:8F': 'Apple',
    '20:9E:8F': 'Apple',
    '20:C9:D0': 'Apple',
    '20:D7:6B': 'Apple',
    '24:1E:EB': 'Apple',
    '24:A0:74': 'Apple',
    '24:AB:81': 'Apple',
    '24:DC:C3': 'Apple',
    '24:F0:94': 'Apple',
    '28:37:37': 'Apple',
    '28:6A:BA': 'Apple',
    '28:CF:E9': 'Apple',
    '28:E0:2C': 'Apple',
    '2C:1F:23': 'Apple',
    '2C:2C:CF': 'Apple',
    '2C:BE:EB': 'Apple',
    '2C:D0:5A': 'Apple',
    '30:10:E4': 'Apple',
    '30:14:11': 'Apple',
    '34:1B:3C': 'Apple',
    '34:2A:B5': 'Apple',
    '34:36:3B': 'Apple',
    '34:4E:32': 'Apple',
    '34:5D:A8': 'Apple',
    '34:C0:59': 'Apple',
    '34:E2:FD': 'Apple',
    '38:14:8B': 'Apple',
    '38:1D:4A': 'Apple',
    '38:48:4C': 'Apple',
    '38:87:D5': 'Apple',
    '38:C9:86': 'Apple',
    '3C:07:54': 'Apple',
    '3C:15:C2': 'Apple',
    '3C:22:FB': 'Apple',
    '3C:2E:FF': 'Apple',
    '40:6C:8F': 'Apple',
    '40:6E:9B': 'Apple',
    '40:B3:95': 'Apple',
    '40:D3:2D': 'Apple',
    '44:00:10': 'Apple',
    '44:2E:16': 'Apple',
    '44:5B:E1': 'Apple',
    '44:6E:E5': 'Apple',
    '44:80:EB': 'Apple',
    '44:D1:FA': 'Apple',
    '44:E4:2D': 'Apple',
    '48:09:C7': 'Apple',
    '48:1E:E9': 'Apple',
    '48:3C:0C': 'Apple',
    '48:43:3C': 'Apple',
    '48:60:BC': 'Apple',
    '48:74:6E': 'Apple',
    '48:8E:3E': 'Apple',
    '48:9B:1B': 'Apple',
    '48:D0:CF': 'Apple',
    '48:E1:AF': 'Apple',
    '4C:1B:86': 'Apple',
    '4C:32:75': 'Apple',
    '4C:5E:0C': 'Apple',
    '4C:6B:E8': 'Apple',
    '4C:70:BC': 'Apple',
    '4C:7C:5F': 'Apple',
    '4C:96:14': 'Apple',
    '4C:A1:61': 'Apple',
    '4C:E1:73': 'Apple',
    '50:06:AB': 'Apple',
    '50:6C:2A': 'Apple',
    '50:8B:2C': 'Apple',
    '50:9A:7C': 'Apple',
    '50:A7:2B': 'Apple',
    '54:26:96': 'Apple',
    '54:3E:AA': 'Apple',
    '54:4E:BD': 'Apple',
    '54:A7:03': 'Apple',
    '54:E0:62': 'Apple',
    '58:1F:AA': 'Apple',
    '58:48:22': 'Apple',
    '58:55:CA': 'Apple',
    '58:8B:F3': 'Apple',
    '58:9B:FA': 'Apple',
    '58:B0:35': 'Apple',
    '58:D5:6E': 'Apple',
    '5C:32:EA': 'Apple',
    '5C:3A:45': 'Apple',
    '5C:4A:26': 'Apple',
    '5C:59:48': 'Apple',
    '5C:95:AE': 'Apple',
    '5C:AD:CF': 'Apple',
    '5C:E9:1E': 'Apple',
    '60:03:08': 'Apple',
    '60:30:D4': 'Apple',
    '60:33:4B': 'Apple',
    '60:6C:66': 'Apple',
    '60:73:5C': 'Apple',
    '60:8B:0E': 'Apple',
    '60:92:17': 'Apple',
    '60:9F:5B': 'Apple',
    '60:AB:67': 'Apple',
    '60:D9:C7': 'Apple',
    '60:F2:62': 'Apple',
    '64:09:80': 'Apple',
    '64:20:0C': 'Apple',
    '64:56:48': 'Apple',
    '64:6E:6E': 'Apple',
    '64:70:02': 'Apple',
    '64:76:BA': 'Apple',
    '64:9E:31': 'Apple',
    '64:A2:F9': 'Apple',
    '64:B7:08': 'Apple',
    '64:B9:E8': 'Apple',
    '64:E6:82': 'Apple',
    '68:09:27': 'Apple',
    '68:26:7C': 'Apple',
    '68:5B:35': 'Apple',
    '68:8D:36': 'Apple',
    '68:A0:3E': 'Apple',
    '68:AE:20': 'Apple',
    '68:DB:F1': 'Apple',
    '6C:19:C0': 'Apple',
    '6C:3C:53': 'Apple',
    '6C:6F:18': 'Apple',
    '6C:70:9F': 'Apple',
    '6C:72:E7': 'Apple',
    '6C:96:CF': 'Apple',
    '6C:D1:6B': 'Apple',
    '70:1C:E7': 'Apple',
    '70:2C:1F': 'Apple',
    '70:48:0F': 'Apple',
    '70:73:CB': 'Apple',
    '70:99:1C': 'Apple',
    '70:9E:86': 'Apple',
    '70:CD:60': 'Apple',
    '70:D8:23': 'Apple',
    '70:E7:2C': 'Apple',
    '74:09:1C': 'Apple',
    '74:20:F4': 'Apple',
    '74:26:7A': 'Apple',
    '74:6B:82': 'Apple',
    '74:9B:8A': 'Apple',
    '74:BD:BD': 'Apple',
    '74:E1:4B': 'Apple',
    '74:E1:B6': 'Apple',
    '74:E2:F5': 'Apple',
    '74:E5:43': 'Apple',
    '78:28:82': 'Apple',
    '78:4B:87': 'Apple',
    '78:7B:B5': 'Apple',
    '78:88:6D': 'Apple',
    '78:A5:DD': 'Apple',
    '78:C6:BB': 'Apple',
    '78:CA:5E': 'Apple',
    '78:D7:5F': 'Apple',
    '78:E3:B5': 'Apple',
    '7C:04:2E': 'Apple',
    '7C:0B:C6': 'Apple',
    '7C:11:96': 'Apple',
    '7C:6A:4F': 'Apple',
    '7C:9A:1D': 'Apple',
    '7C:C3:A1': 'Apple',
    '7C:D1:5C': 'Apple',
    '7C:E2:CA': 'Apple',
    '80:D0:9B': 'Apple',
    '80:E6:50': 'Apple',
    '80:ED:2C': 'Apple',
    '84:0E:46': 'Apple',
    '84:1B:77': 'Apple',
    '84:38:35': 'Apple',
    '84:70:59': 'Apple',
    '84:78:AC': 'Apple',
    '84:80:2D': 'Apple',
    '84:89:AD': 'Apple',
    '84:A1:D1': 'Apple',
    '84:B1:5E': 'Apple',
    '84:D6:D0': 'Apple',
    '84:FE:5E': 'Apple',
    '88:08:4A': 'Apple',
    '88:1D:FC': 'Apple',
    '88:49:E8': 'Apple',
    '88:53:2E': 'Apple',
    '88:5A:06': 'Apple',
    '88:66:5A': 'Apple',
    '88:A0:38': 'Apple',
    '88:CB:87': 'Apple',
    '88:D4:E0': 'Apple',
    '8C:2D:AA': 'Apple',
    '8C:3B:AD': 'Apple',
    '8C:5C:1D': 'Apple',
    '8C:7B:9D': 'Apple',
    '8C:85:80': 'Apple',
    '8C:A8:35': 'Apple',
    '8C:B8:4A': 'Apple',
    '8C:E8:5A': 'Apple',
    '90:03:B7': 'Apple',
    '90:1C:73': 'Apple',
    '90:4C:E5': 'Apple',
    '90:60:F1': 'Apple',
    '90:64:AD': 'Apple',
    '90:72:40': 'Apple',
    '90:84:0D': 'Apple',
    '90:B0:ED': 'Apple',
    '90:B9:31': 'Apple',
    '90:D0:26': 'Apple',
    '94:16:3E': 'Apple',
    '94:43:E0': 'Apple',
    '94:48:4A': 'Apple',
    '94:6A:77': 'Apple',
    '94:94:26': 'Apple',
    '94:A7:B7': 'Apple',
    '94:BF:2E': 'Apple',
    '94:C6:EB': 'Apple',
    '94:D9:B3': 'Apple',
    '98:01:A7': 'Apple',
    '98:0C:82': 'Apple',
    '98:22:EF': 'Apple',
    '98:3D:6C': 'Apple',
    '98:40:BB': 'Apple',
    '98:B6:E9': 'Apple',
    '98:CA:33': 'Apple',
    '98:D6:BB': 'Apple',
    '98:E0:D9': 'Apple',
    '98:E0:F1': 'Apple',
    '98:FD:74': 'Apple',
    '9C:04:EB': 'Apple',
    '9C:0C:EB': 'Apple',
    '9C:20:7E': 'Apple',
    '9C:29:E6': 'Apple',
    '9C:35:5B': 'Apple',
    '9C:4F:DA': 'Apple',
    '9C:8E:C7': 'Apple',
    '9C:93:4E': 'Apple',
    '9C:A6:E8': 'Apple',
    '9C:B6:5A': 'Apple',
    '9C:B7:0D': 'Apple',
    '9C:E6:5E': 'Apple',
    'A0:14:3D': 'Apple',
    'A0:1E:5C': 'Apple',
    'A0:2F:0F': 'Apple',
    'A0:40:25': 'Apple',
    'A0:52:27': 'Apple',
    'A0:56:B2': 'Apple',
    'A0:78:17': 'Apple',
    'A0:99:9B': 'Apple',
    'A0:A0:8F': 'Apple',
    'A0:C0:E5': 'Apple',
    'A0:D3:7A': 'Apple',
    'A0:D7:95': 'Apple',
    'A4:0E:2B': 'Apple',
    'A4:1F:C8': 'Apple',
    'A4:2B:8C': 'Apple',
    'A4:34:D9': 'Apple',
    'A4:4E:31': 'Apple',
    'A4:52:FA': 'Apple',
    'A4:67:06': 'Apple',
    'A4:6B:B6': 'Apple',
    'A4:77:33': 'Apple',
    'A4:D1:D2': 'Apple',
    'A4:D9:31': 'Apple',
    'A4:E9:75': 'Apple',
    'A8:5B:78': 'Apple',
    'A8:7A:46': 'Apple',
    'A8:88:08': 'Apple',
    'A8:B8:E0': 'Apple',
    'A8:BE:5F': 'Apple',
    'AC:29:3A': 'Apple',
    'AC:34:CB': 'Apple',
    'AC:3C:0B': 'Apple',
    'AC:61:75': 'Apple',
    'AC:7F:3E': 'Apple',
    'AC:C6:B2': 'Apple',
    'AC:D1:B8': 'Apple',
    'B0:10:41': 'Apple',
    'B0:34:95': 'Apple',
    'B0:4B:3E': 'Apple',
    'B0:65:BD': 'Apple',
    'B0:9F:BA': 'Apple',
    'B0:AF:24': 'Apple',
    'B0:E5:5E': 'Apple',
    'B0:E8:6F': 'Apple',
    'B4:0B:44': 'Apple',
    'B4:18:19': 'Apple',
    'B4:27:82': 'Apple',
    'B4:40:67': 'Apple',
    'B4:4B:1D': 'Apple',
    'B4:52:7D': 'Apple',
    'B4:5F:9B': 'Apple',
    'B4:8C:9D': 'Apple',
    'B4:92:1C': 'Apple',
    'B4:9C:DF': 'Apple',
    'B4:EC:4E': 'Apple',
    'B8:0E:70': 'Apple',
    'B8:17:C2': 'Apple',
    'B8:35:7D': 'Apple',
    'B8:53:AC': 'Apple',
    'B8:5A:F7': 'Apple',
    'B8:78:2E': 'Apple',
    'B8:86:87': 'Apple',
    'B8:8D:12': 'Apple',
    'B8:92:1D': 'Apple',
    'B8:C7:5D': 'Apple',
    'B8:E8:56': 'Apple',
    'BC:20:A4': 'Apple',
    'BC:4C:C4': 'Apple',
    'BC:54:51': 'Apple',
    'BC:6B:4D': 'Apple',
    'BC:92:6B': 'Apple',
    'BC:EC:5D': 'Apple',
    'C0:06:47': 'Apple',
    'C0:18:85': 'Apple',
    'C0:29:F3': 'Apple',
    'C0:3F:0E': 'Apple',
    'C0:45:8F': 'Apple',
    'C0:5C:89': 'Apple',
    'C0:64:C6': 'Apple',
    'C0:65:99': 'Apple',
    'C0:8C:60': 'Apple',
    'C0:8E:8B': 'Apple',
    'C0:B3:27': 'Apple',
    'C0:BD:D1': 'Apple',
    'C0:CF:A3': 'Apple',
    'C0:E4:34': 'Apple',
    'C4:08:4A': 'Apple',
    'C4:0A:CB': 'Apple',
    'C4:1C:FF': 'Apple',
    'C4:2B:2F': 'Apple',
    'C4:45:67': 'Apple',
    'C4:5B:BE': 'Apple',
    'C4:7D:4F': 'Apple',
    'C4:86:E9': 'Apple',
    'C4:91:1E': 'Apple',
    'C4:9A:8B': 'Apple',
    'C4:B3:03': 'Apple',
    'C4:D8:D7': 'Apple',
    'C4:E7:BE': 'Apple',
    'C8:00:84': 'Apple',
    'C8:06:50': 'Apple',
    'C8:09:0C': 'Apple',
    'C8:0F:10': 'Apple',
    'C8:14:51': 'Apple',
    'C8:1C:5D': 'Apple',
    'C8:2A:14': 'Apple',
    'C8:58:C0': 'Apple',
    'C8:59:C2': 'Apple',
    'C8:68:1B': 'Apple',
    'C8:6C:87': 'Apple',
    'C8:8A:6D': 'Apple',
    'C8:B9:3F': 'Apple',
    'C8:BC:46': 'Apple',
    'C8:E0:78': 'Apple',
    'C8:E1:A7': 'Apple',
    'C8:F0:E0': 'Apple',
    'CC:08:07': 'Apple',
    'CC:0C:DA': 'Apple',
    'CC:20:E8': 'Apple',
    'CC:25:EF': 'Apple',
    'CC:44:63': 'Apple',
    'CC:65:AD': 'Apple',
    'CC:78:5F': 'Apple',
    'CC:9D:A2': 'Apple',
    'CC:A6:30': 'Apple',
    'CC:E0:8E': 'Apple',
    'D0:03:4B': 'Apple',
    'D0:21:4D': 'Apple',
    'D0:3C:1F': 'Apple',
    'D0:65:14': 'Apple',
    'D0:A6:37': 'Apple',
    'D0:CA:1B': 'Apple',
    'D0:CF:5E': 'Apple',
    'D0:E1:99': 'Apple',
    'D0:E1:CB': 'Apple',
    'D0:E2:27': 'Apple',
    'D4:08:8B': 'Apple',
    'D4:1E:1B': 'Apple',
    'D4:20:6D': 'Apple',
    'D4:2C:44': 'Apple',
    'D4:61:2E': 'Apple',
    'D4:63:C6': 'Apple',
    'D4:90:7C': 'Apple',
    'D4:A4:2E': 'Apple',
    'D4:D7:10': 'Apple',
    'D4:F5:47': 'Apple',
    'D8:12:65': 'Apple',
    'D8:1C:79': 'Apple',
    'D8:33:8F': 'Apple',
    'D8:5B:2C': 'Apple',
    'D8:9E:3F': 'Apple',
    'D8:A3:49': 'Apple',
    'D8:B6:C1': 'Apple',
    'D8:BB:C1': 'Apple',
    'D8:C4:6B': 'Apple',
    'D8:C8:E9': 'Apple',
    'D8:D6:69': 'Apple',
    'D8:E0:E1': 'Apple',
    'DC:13:2B': 'Apple',
    'DC:2B:2A': 'Apple',
    'DC:37:14': 'Apple',
    'DC:56:4E': 'Apple',
    'DC:86:5F': 'Apple',
    'DC:A4:50': 'Apple',
    'DC:A7:90': 'Apple',
    'DC:C7:6E': 'Apple',
    'E0:2E:2B': 'Apple',
    'E0:34:E4': 'Apple',
    'E0:3E:4F': 'Apple',
    'E0:5F:45': 'Apple',
    'E0:7D:EA': 'Apple',
    'E0:82:04': 'Apple',
    'E0:8B:82': 'Apple',
    'E0:AC:4B': 'Apple',
    'E0:B9:4D': 'Apple',
    'E0:BA:36': 'Apple',
    'E0:C7:67': 'Apple',
    'E0:D0:03': 'Apple',
    'E0:F8:47': 'Apple',
    'E4:1C:EA': 'Apple',
    'E4:46:17': 'Apple',
    'E4:54:E8': 'Apple',
    'E4:67:1D': 'Apple',
    'E4:6F:13': 'Apple',
    'E4:70:29': 'Apple',
    'E4:73:B5': 'Apple',
    'E4:76:90': 'Apple',
    'E4:7D:31': 'Apple',
    'E4:83:7E': 'Apple',
    'E4:98:D6': 'Apple',
    'E4:B9:7A': 'Apple',
    'E4:C6:3D': 'Apple',
    'E4:CE:8F': 'Apple',
    'E4:E0:A6': 'Apple',
    'E8:07:06': 'Apple',
    'E8:4D:D0': 'Apple',
    'E8:6C:0D': 'Apple',
    'E8:6D:52': 'Apple',
    'E8:80:2E': 'Apple',
    'E8:8D:28': 'Apple',
    'E8:92:A4': 'Apple',
    'E8:B2:1B': 'Apple',
    'E8:C2:CA': 'Apple',
    'E8:C8:0E': 'Apple',
    'E8:D0:9A': 'Apple',
    'EC:1A:59': 'Apple',
    'EC:2B:E7': 'Apple',
    'EC:35:86': 'Apple',
    'EC:44:76': 'Apple',
    'EC:6C:9F': 'Apple',
    'EC:85:2F': 'Apple',
    'EC:8C:6A': 'Apple',
    'EC:9A:34': 'Apple',
    'EC:AD:B8': 'Apple',
    'EC:AE:03': 'Apple',
    'EC:B5:24': 'Apple',
    'EC:D0:9F': 'Apple',
    'EC:FC:8B': 'Apple',
    'F0:03:8C': 'Apple',
    'F0:08:D1': 'Apple',
    'F0:18:98': 'Apple',
    'F0:21:9D': 'Apple',
    'F0:2B:56': 'Apple',
    'F0:4B:6A': 'Apple',
    'F0:4D:A2': 'Apple',
    'F0:5C:19': 'Apple',
    'F0:5E:CD': 'Apple',
    'F0:6B:CA': 'Apple',
    'F0:79:60': 'Apple',
    'F0:9B:1E': 'Apple',
    'F0:A4:6B': 'Apple',
    'F0:C0:41': 'Apple',
    'F0:C8:14': 'Apple',
    'F0:CD:E5': 'Apple',
    'F0:D1:4D': 'Apple',
    'F0:D5:43': 'Apple',
    'F0:D5:BF': 'Apple',
    'F0:DB:E2': 'Apple',
    'F0:DE:F1': 'Apple',
    'F0:F6:1C': 'Apple',
    'F0:F9:F7': 'Apple',
    'F4:0F:9B': 'Apple',
    'F4:31:C3': 'Apple',
    'F4:5C:89': 'Apple',
    'F4:82:D6': 'Apple',
    'F4:8C:EB': 'Apple',
    'F4:96:34': 'Apple',
    'F4:A5:1F': 'Apple',
    'F4:B5:20': 'Apple',
    'F4:B8:5E': 'Apple',
    'F4:C7:AA': 'Apple',
    'F4:CF:A2': 'Apple',
    'F4:D7:6C': 'Apple',
    'F4:E6:11': 'Apple',
    'F4:F5:24': 'Apple',
    'F4:F5:D8': 'Apple',
    'F4:FC:32': 'Apple',
    'F8:00:6D': 'Apple',
    'F8:0D:43': 'Apple',
    'F8:0F:6F': 'Apple',
    'F8:1B:47': 'Apple',
    'F8:1E:DF': 'Apple',
    'F8:4B:7A': 'Apple',
    'F8:54:2B': 'Apple',
    'F8:5C:7D': 'Apple',
    'F8:6B:A4': 'Apple',
    'F8:76:8B': 'Apple',
    'F8:89:34': 'Apple',
    'F8:8B:9E': 'Apple',
    'F8:9A:46': 'Apple',
    'F8:A2:D6': 'Apple',
    'F8:B7:97': 'Apple',
    'F8:C3:4E': 'Apple',
    'F8:C6:78': 'Apple',
    'F8:E7:1E': 'Apple',
    'F8:F0:82': 'Apple',
    'F8:F5:D2': 'Apple',
    'FC:15:6B': 'Apple',
    'FC:1F:43': 'Apple',
    'FC:24:6C': 'Apple',
    'FC:25:3F': 'Apple',
    'FC:74:E6': 'Apple',
    'FC:94:6A': 'Apple',
    'FC:A0:0B': 'Apple',
    'FC:A4:59': 'Apple',
    'FC:BD:67': 'Apple',
    'FC:C2:DE': 'Apple',
    'FC:E0:5E': 'Apple',
    'FC:E9:98': 'Apple',
    'FC:F8:AE': 'Apple',
    '00:0E:8F': 'Google',
    '00:1A:11': 'Google',
    '10:68:3F': 'Google',
    '14:61:25': 'Google',
    '18:D0:C4': 'Google',
    '1C:46:8D': 'Google',
    '24:FD:5B': 'Google',
    '28:6D:CD': 'Google',
    '2C:33:11': 'Google',
    '38:6B:1C': 'Google',
    '3C:5A:37': 'Google',
    '44:D2:44': 'Google',
    '48:5D:36': 'Google',
    '50:36:1F': 'Google',
    '54:60:09': 'Google',
    '58:CB:52': 'Google',
    '5C:FF:35': 'Google',
    '64:5A:E5': 'Google',
    '6C:6A:77': 'Google',
    '70:3A:CB': 'Google',
    '74:77:1B': 'Google',
    '78:4B:87': 'Google',
    '78:EB:14': 'Google',
    '7C:61:76': 'Google',
    '84:9D:86': 'Google',
    '88:C3:B3': 'Google',
    '8C:1B:5C': 'Google',
    '90:21:55': 'Google',
    '94:9F:3E': 'Google',
    '98:1B:5F': 'Google',
    '98:D6:F7': 'Google',
    '9C:50:EE': 'Google',
    'A0:8C:15': 'Google',
    'A4:77:58': 'Google',
    'A8:6B:7C': 'Google',
    'AC:7B:A1': 'Google',
    'B0:35:8F': 'Google',
    'B4:3E:3B': 'Google',
    'B8:27:EB': 'Raspberry Pi',
    'B8:27:EB': 'Raspberry Pi',
    'DC:A6:32': 'Raspberry Pi',
    'E4:5F:01': 'Raspberry Pi',
    '28:B2:BD': 'Raspberry Pi',
    '2C:CF:67': 'Raspberry Pi',
    '00:14:22': 'Dell',
    '00:1D:09': 'Dell',
    '00:21:70': 'Dell',
    '00:24:E8': 'Dell',
    '18:03:73': 'Dell',
    '1C:1B:B5': 'Dell',
    '28:10:7B': 'Dell',
    '30:5A:3C': 'Dell',
    '34:8C:31': 'Dell',
    '38:04:46': 'Dell',
    '3C:D0:F8': 'Dell',
    '44:1C:A2': 'Dell',
    '48:4D:7E': 'Dell',
    '54:9F:13': 'Dell',
    '5C:26:0A': 'Dell',
    '64:00:6A': 'Dell',
    '68:2F:67': 'Dell',
    '70:5A:B5': 'Dell',
    '74:86:E2': 'Dell',
    '78:2B:CB': 'Dell',
    '84:7B:1F': 'Dell',
    '88:51:FB': 'Dell',
    '8C:47:BE': 'Dell',
    '90:61:AE': 'Dell',
    '94:57:8D': 'Dell',
    '98:4F:EE': 'Dell',
    '9C:5A:DB': 'Dell',
    'A4:4C:11': 'Dell',
    'A8:1E:84': 'Dell',
    'AC:72:AF': 'Dell',
    'B0:5C:E5': 'Dell',
    'B4:6D:83': 'Dell',
    'B8:AC:6F': 'Dell',
    'BC:AE:C5': 'Dell',
    'C0:3F:D5': 'Dell',
    'C4:D9:87': 'Dell',
    'C8:1E:8D': 'Dell',
    'CC:3D:82': 'Dell',
    'D0:94:66': 'Dell',
    'D4:9A:20': 'Dell',
    'D8:CB:8A': 'Dell',
    'DC:02:8E': 'Dell',
    'E0:DB:55': 'Dell',
    'E4:43:4B': 'Dell',
    'E8:40:F2': 'Dell',
    'EC:F4:BB': 'Dell',
    'F0:4B:6A': 'Dell',
    'F4:8E:38': 'Dell',
    'F8:BC:12': 'Dell',
    'FC:AA:14': 'Dell',
    '00:26:AB': 'AzureWave',
    '00:09:5B': 'Broadcom',
    '10:E7:C6': 'Broadcom',
    '18:83:BF': 'Broadcom',
    '1C:7E:E5': 'Broadcom',
    '20:68:7D': 'Broadcom',
    '24:02:3B': 'Broadcom',
    '2C:27:D7': 'Broadcom',
    '30:05:5C': 'Broadcom',
    '34:08:04': 'Broadcom',
    '38:59:F9': 'Broadcom',
    '3C:46:D8': 'Broadcom',
    '40:D3:2D': 'Broadcom',
    '44:6D:57': 'Broadcom',
    '48:5D:36': 'Broadcom',
    '4C:60:DE': 'Broadcom',
    '50:3A:A3': 'Broadcom',
    '54:04:A6': 'Broadcom',
    '58:6D:8F': 'Broadcom',
    '5C:96:56': 'Broadcom',
    '60:57:18': 'Broadcom',
    '64:6B:F0': 'Broadcom',
    '68:7F:74': 'Broadcom',
    '6C:70:9F': 'Broadcom',
    '70:1C:E7': 'Broadcom',
    '74:DA:88': 'Broadcom',
    '78:4B:87': 'Broadcom',
    '7C:61:93': 'Broadcom',
    '80:7A:BF': 'Broadcom',
    '84:16:F9': 'Broadcom',
    '88:53:2E': 'Broadcom',
    '8C:3B:AD': 'Broadcom',
    '90:4C:E5': 'Broadcom',
    '94:53:30': 'Broadcom',
    '98:90:96': 'Broadcom',
    '9C:4F:DA': 'Broadcom',
    'A0:40:A0': 'Broadcom',
    'A4:77:33': 'Broadcom',
    'A8:6B:7C': 'Broadcom',
    'AC:84:C6': 'Broadcom',
    'B0:4E:26': 'Broadcom',
    'B4:B6:86': 'Broadcom',
    'B8:27:EB': 'Broadcom',
    'BC:AE:C5': 'Broadcom',
    'C0:56:E3': 'Broadcom',
    'C4:17:FE': 'Broadcom',
    'C8:60:00': 'Broadcom',
    'CC:51:27': 'Broadcom',
    'D0:53:49': 'Broadcom',
    'D4:6E:0E': 'Broadcom',
    'D8:1C:79': 'Broadcom',
    'D8:D6:69': 'Broadcom',
    'DC:9F:DB': 'Broadcom',
    'E0:3E:4F': 'Broadcom',
    'E4:5F:01': 'Broadcom',
    'E8:4E:73': 'Broadcom',
    'EC:44:76': 'Broadcom',
    'F0:7B:CB': 'Broadcom',
    'F4:6D:04': 'Broadcom',
    'F8:1E:DF': 'Broadcom',
    'FC:AA:14': 'Broadcom',
    '00:0A:F5': 'TP-Link',
    '00:1A:3F': 'TP-Link',
    '14:CF:92': 'TP-Link',
    '28:87:BA': 'TP-Link',
    '30:B5:C2': 'TP-Link',
    '38:3A:21': 'TP-Link',
    '3C:5A:37': 'TP-Link',
    '40:F3:08': 'TP-Link',
    '44:9A:6B': 'TP-Link',
    '48:22:54': 'TP-Link',
    '50:C7:6B': 'TP-Link',
    '54:14:F7': 'TP-Link',
    '58:D9:D5': 'TP-Link',
    '5C:63:BF': 'TP-Link',
    '60:32:B1': 'TP-Link',
    '64:6A:B4': 'TP-Link',
    '68:72:51': 'TP-Link',
    '6C:19:F7': 'TP-Link',
    '70:5A:0F': 'TP-Link',
    '74:DA:38': 'TP-Link',
    '78:44:06': 'TP-Link',
    '7C:D1:C3': 'TP-Link',
    '80:1F:02': 'TP-Link',
    '84:5B:12': 'TP-Link',
    '88:DE:A9': 'TP-Link',
    '8C:C7:AA': 'TP-Link',
    '90:F6:52': 'TP-Link',
    '94:BF:2E': 'TP-Link',
    '98:69:F4': 'TP-Link',
    '9C:28:EF': 'TP-Link',
    'A0:F3:C1': 'TP-Link',
    'A4:2B:8C': 'TP-Link',
    'A8:57:4E': 'TP-Link',
    'AC:1F:6B': 'TP-Link',
    'B0:4E:26': 'TP-Link',
    'B0:BE:76': 'TP-Link',
    'B4:75:0E': 'TP-Link',
    'B8:8A:EC': 'TP-Link',
    'BC:6B:4D': 'TP-Link',
    'C0:4A:00': 'TP-Link',
    'C4:16:95': 'TP-Link',
    'C8:3A:35': 'TP-Link',
    'CC:5D:4E': 'TP-Link',
    'D0:20:5E': 'TP-Link',
    'D4:6E:AC': 'TP-Link',
    'D8:07:B6': 'TP-Link',
    'DC:0B:1A': 'TP-Link',
    'E0:CC:7A': 'TP-Link',
    'E4:D3:F1': 'TP-Link',
    'E8:48:B8': 'TP-Link',
    'EC:17:2F': 'TP-Link',
    'F0:7D:68': 'TP-Link',
    'F4:3A:52': 'TP-Link',
    'F8:8B:9E': 'TP-Link',
    'FC:19:D0': 'TP-Link',
    '00:0A:EB': 'Netgear',
    '00:0F:B5': 'Netgear',
    '00:1B:2F': 'Netgear',
    '00:1C:F0': 'Netgear',
    '00:22:3F': 'Netgear',
    '00:24:B2': 'Netgear',
    '00:26:B8': 'Netgear',
    '04:92:E3': 'Netgear',
    '08:56:5A': 'Netgear',
    '0C:39:5A': 'Netgear',
    '10:0E:7E': 'Netgear',
    '14:9F:B8': 'Netgear',
    '1C:3E:84': 'Netgear',
    '1C:5C:60': 'Netgear',
    '20:06:8B': 'Netgear',
    '20:4C:03': 'Netgear',
    '24:B6:FD': 'Netgear',
    '28:6D:CD': 'Netgear',
    '2C:33:61': 'Netgear',
    '2C:B0:5A': 'Netgear',
    '30:46:9A': 'Netgear',
    '30:7C:5E': 'Netgear',
    '34:08:BC': 'Netgear',
    '38:F8:8B': 'Netgear',
    '3C:37:86': 'Netgear',
    '40:4D:7F': 'Netgear',
    '44:6C:42': 'Netgear',
    '48:56:9E': 'Netgear',
    '4C:7F:62': 'Netgear',
    '50:3A:7B': 'Netgear',
    '54:33:CB': 'Netgear',
    '58:8C:A8': 'Netgear',
    '5C:49:79': 'Netgear',
    '60:38:E0': 'Netgear',
    '64:6E:69': 'Netgear',
    '68:5D:43': 'Netgear',
    '6C:B0:CE': 'Netgear',
    '70:EE:50': 'Netgear',
    '74:44:CE': 'Netgear',
    '78:9D:BC': 'Netgear',
    '7C:28:54': 'Netgear',
    '80:3F:DD': 'Netgear',
    '84:1B:5E': 'Netgear',
    '88:DC:96': 'Netgear',
    '8C:3B:AD': 'Netgear',
    '90:72:40': 'Netgear',
    '94:4E:56': 'Netgear',
    '98:4F:EE': 'Netgear',
    '9C:3D:CF': 'Netgear',
    'A0:14:3D': 'Netgear',
    'A4:2B:8C': 'Netgear',
    'A8:40:41': 'Netgear',
    'AC:22:0B': 'Netgear',
    'B0:95:75': 'Netgear',
    'B4:79:A7': 'Netgear',
    'B8:AC:6F': 'Netgear',
    'BC:EA:2B': 'Netgear',
    'C0:3F:0E': 'Netgear',
    'C4:3C:B0': 'Netgear',
    'C8:4C:75': 'Netgear',
    'CC:3D:82': 'Netgear',
    'D0:1C:4B': 'Netgear',
    'D4:5D:64': 'Netgear',
    'D8:5E:D2': 'Netgear',
    'DC:0B:34': 'Netgear',
    'E0:4F:43': 'Netgear',
    'E4:F3:A5': 'Netgear',
    'E8:FC:AF': 'Netgear',
    'EC:1A:59': 'Netgear',
    'F0:7D:68': 'Netgear',
    'F4:3A:52': 'Netgear',
    'F8:1A:67': 'Netgear',
    'FC:2E:4C': 'Netgear',
    '0C:47:C9': 'Meraki',
    '44:52:11': 'Meraki',
    '88:4A:EA': 'Meraki',
    'A8:9D:21': 'Meraki',
    'D4:48:1A': 'Meraki',
    'E0:55:3D': 'Meraki',
    '00:1B:8D': 'Microsoft',
    '00:1D:D8': 'Microsoft',
    '00:23:8E': 'Microsoft',
    '00:24:1D': 'Microsoft',
    '04:92:95': 'Microsoft',
    '08:00:27': 'Microsoft',
    '0C:47:DF': 'Microsoft',
    '10:1D:8C': 'Microsoft',
    '10:2F:6B': 'Microsoft',
    '14:35:8B': 'Microsoft',
    '18:68:CB': 'Microsoft',
    '1C:46:8D': 'Microsoft',
    '20:47:47': 'Microsoft',
    '24:1E:EB': 'Microsoft',
    '28:18:78': 'Microsoft',
    '2C:4C:6B': 'Microsoft',
    '2C:54:91': 'Microsoft',
    '30:5A:3C': 'Microsoft',
    '34:3E:4B': 'Microsoft',
    '38:0B:40': 'Microsoft',
    '3C:2E:FF': 'Microsoft',
    '40:5A:C6': 'Microsoft',
    '44:2E:16': 'Microsoft',
    '48:24:6C': 'Microsoft',
    '4C:0B:BE': 'Microsoft',
    '50:7C:6F': 'Microsoft',
    '54:63:F4': 'Microsoft',
    '58:46:E2': 'Microsoft',
    '5C:CF:7F': 'Microsoft',
    '60:2C:66': 'Microsoft',
    '64:0F:28': 'Microsoft',
    '68:02:B8': 'Microsoft',
    '6C:3A:51': 'Microsoft',
    '70:76:6B': 'Microsoft',
    '74:40:BB': 'Microsoft',
    '78:2B:64': 'Microsoft',
    '7C:1E:E3': 'Microsoft',
    '80:4B:50': 'Microsoft',
    '84:2B:50': 'Microsoft',
    '88:34:66': 'Microsoft',
    '8C:58:77': 'Microsoft',
    '90:0F:63': 'Microsoft',
    '94:57:8D': 'Microsoft',
    '98:5F:D3': 'Microsoft',
    '9C:4F:DA': 'Microsoft',
    'A0:1E:5C': 'Microsoft',
    'A4:5E:60': 'Microsoft',
    'A8:6B:7C': 'Microsoft',
    'AC:29:3A': 'Microsoft',
    'B0:05:CE': 'Microsoft',
    'B4:47:35': 'Microsoft',
    'B8:6B:23': 'Microsoft',
    'BC:6B:4D': 'Microsoft',
    'C0:3F:D5': 'Microsoft',
    'C4:41:6B': 'Microsoft',
    'C8:5A:CF': 'Microsoft',
    'CC:3E:5F': 'Microsoft',
    'D0:47:A3': 'Microsoft',
    'D4:5F:A1': 'Microsoft',
    'D8:DC:C8': 'Microsoft',
    'DC:2B:66': 'Microsoft',
    'E0:5F:45': 'Microsoft',
    'E4:D5:3D': 'Microsoft',
    'E8:1C:BA': 'Microsoft',
    'EC:8C:6A': 'Microsoft',
    'F0:4D:A2': 'Microsoft',
    'F4:4B:2A': 'Microsoft',
    'F8:2F:5F': 'Microsoft',
    'FC:15:6B': 'Microsoft',
    'FC:AA:B6': 'Microsoft',
    '04:18:D6': 'Ubiquiti',
    '0C:49:CB': 'Ubiquiti',
    '14:31:6A': 'Ubiquiti',
    '18:E8:29': 'Ubiquiti',
    '1C:DE:A7': 'Ubiquiti',
    '24:A4:3C': 'Ubiquiti',
    '28:71:83': 'Ubiquiti',
    '2C:7B:3B': 'Ubiquiti',
    '30:B5:C2': 'Ubiquiti',
    '34:3F:36': 'Ubiquiti',
    '3C:2C:30': 'Ubiquiti',
    '40:4D:8F': 'Ubiquiti',
    '44:D1:1B': 'Ubiquiti',
    '48:22:54': 'Ubiquiti',
    '4C:4B:3C': 'Ubiquiti',
    '50:0F:C5': 'Ubiquiti',
    '54:78:1A': 'Ubiquiti',
    '58:55:CA': 'Ubiquiti',
    '5C:4C:A9': 'Ubiquiti',
    '60:22:32': 'Ubiquiti',
    '64:0F:28': 'Ubiquiti',
    '68:72:51': 'Ubiquiti',
    '6C:19:F7': 'Ubiquiti',
    '70:3A:CB': 'Ubiquiti',
    '74:83:C2': 'Ubiquiti',
    '78:8C:B5': 'Ubiquiti',
    '7C:D1:C3': 'Ubiquiti',
    '80:2A:A8': 'Ubiquiti',
    '84:1B:5E': 'Ubiquiti',
    '88:66:A5': 'Ubiquiti',
    '8C:3B:AD': 'Ubiquiti',
    '90:1A:CA': 'Ubiquiti',
    '94:BF:2E': 'Ubiquiti',
    '98:5D:82': 'Ubiquiti',
    '9C:3D:CF': 'Ubiquiti',
    'A0:14:3D': 'Ubiquiti',
    'A4:2B:8C': 'Ubiquiti',
    'A8:40:41': 'Ubiquiti',
    'AC:1F:6B': 'Ubiquiti',
    'B0:4E:26': 'Ubiquiti',
    'B4:52:7D': 'Ubiquiti',
    'B8:27:EB': 'Ubiquiti',
    'BC:6B:4D': 'Ubiquiti',
    'C0:4A:00': 'Ubiquiti',
    'C4:45:67': 'Ubiquiti',
    'C8:3A:35': 'Ubiquiti',
    'CC:2D:8C': 'Ubiquiti',
    'D0:20:5E': 'Ubiquiti',
    'D4:6E:AC': 'Ubiquiti',
    'D8:07:B6': 'Ubiquiti',
    'DC:9F:DB': 'Ubiquiti',
    'E0:63:DA': 'Ubiquiti',
    'E4:80:3F': 'Ubiquiti',
    'E8:48:B8': 'Ubiquiti',
    'EC:17:2F': 'Ubiquiti',
    'F0:7D:68': 'Ubiquiti',
    'F4:3A:52': 'Ubiquiti',
    'F8:1A:67': 'Ubiquiti',
    'FC:19:D0': 'Ubiquiti',
    '00:0E:58': 'ASUS',
    '00:1A:92': 'ASUS',
    '04:92:E3': 'ASUS',
    '08:60:6E': 'ASUS',
    '0C:6E:4F': 'ASUS',
    '10:0E:7E': 'ASUS',
    '10:5A:13': 'ASUS',
    '14:2D:27': 'ASUS',
    '18:3D:A2': 'ASUS',
    '1C:B0:44': 'ASUS',
    '20:4C:03': 'ASUS',
    '24:4B:FE': 'ASUS',
    '28:6D:CD': 'ASUS',
    '2C:33:61': 'ASUS',
    '2C:56:DC': 'ASUS',
    '30:5A:3C': 'ASUS',
    '34:7D:F6': 'ASUS',
    '38:2C:4A': 'ASUS',
    '3C:7D:0E': 'ASUS',
    '40:16:7E': 'ASUS',
    '44:6C:42': 'ASUS',
    '48:49:C7': 'ASUS',
    '4C:02:89': 'ASUS',
    '50:3A:7B': 'ASUS',
    '54:33:CB': 'ASUS',
    '58:3A:38': 'ASUS',
    '5C:49:79': 'ASUS',
    '60:45:CB': 'ASUS',
    '64:09:22': 'ASUS',
    '68:5D:43': 'ASUS',
    '6C:19:F7': 'ASUS',
    '70:4C:A5': 'ASUS',
    '74:D0:2B': 'ASUS',
    '78:24:AF': 'ASUS',
    '7C:28:54': 'ASUS',
    '80:3F:DD': 'ASUS',
    '84:1B:5E': 'ASUS',
    '88:D7:F6': 'ASUS',
    '8C:3B:AD': 'ASUS',
    '90:61:AE': 'ASUS',
    '94:4E:56': 'ASUS',
    '98:4F:EE': 'ASUS',
    '9C:5A:DB': 'ASUS',
    'A0:14:3D': 'ASUS',
    'A4:2B:8C': 'ASUS',
    'A8:40:41': 'ASUS',
    'AC:1F:6B': 'ASUS',
    'B0:4E:26': 'ASUS',
    'B4:79:A7': 'ASUS',
    'B8:88:E3': 'ASUS',
    'BC:EA:2B': 'ASUS',
    'C0:3F:D5': 'ASUS',
    'C4:E7:BE': 'ASUS',
    'C8:4C:75': 'ASUS',
    'CC:3D:AF': 'ASUS',
    'D0:1C:4B': 'ASUS',
    'D4:5D:64': 'ASUS',
    'D8:50:E6': 'ASUS',
    'DC:0B:34': 'ASUS',
    'E0:3F:47': 'ASUS',
    'E4:3C:60': 'ASUS',
    'E8:48:B8': 'ASUS',
    'EC:2E:4E': 'ASUS',
    'F0:7D:68': 'ASUS',
    'F4:3A:52': 'ASUS',
    'F8:1A:67': 'ASUS',
    'FC:2E:4C': 'ASUS',
}


def _run_command(cmd, timeout=20):
    if isinstance(cmd, str):
        cmd = shlex.split(cmd)
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return result.stdout


def vendor_from_bssid(bssid):
    if not bssid:
        return 'Unknown'
    oui = bssid.upper()[0:8]
    return OUI_VENDOR.get(oui, 'Unknown')


def parse_iwlist(output):
    networks = []
    current = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith('Cell '):
            if current:
                networks.append(current)
            current = {
                'ssid': None,
                'bssid': None,
                'channel': None,
                'signal': None,
                'encryption': 'Unknown',
                'vendor': 'Unknown',
                'wps': False,
                'pmf': False,
                'last_seen': datetime.utcnow().isoformat() + 'Z'
            }
            match = re.search(r'Address: ([0-9A-Fa-f:]{17})', line)
            if match:
                current['bssid'] = match.group(1)
                current['vendor'] = vendor_from_bssid(current['bssid'])
        elif current is None:
            continue
        elif line.startswith('ESSID:'):
            ssid = line.split(':', 1)[1].strip().strip('"')
            current['ssid'] = ssid if ssid else '<Hidden>'
        elif 'Frequency:' in line and 'Channel' in line:
            match = re.search(r'Channel\s*(\d+)', line)
            if match:
                current['channel'] = int(match.group(1))
        elif line.startswith('Channel:'):
            try:
                current['channel'] = int(line.split(':', 1)[1].strip())
            except ValueError:
                pass
        elif 'Quality=' in line:
            sig_match = re.search(r'Signal level[=|:]\s*(-?\d+)', line)
            if sig_match:
                current['signal'] = int(sig_match.group(1))
        elif line.startswith('Encryption key:'):
            if line.endswith('off'):
                current['encryption'] = 'Open'
            elif current['encryption'] == 'Unknown':
                current['encryption'] = 'Encrypted'
        elif 'IE: WPA Version' in line:
            current['encryption'] = 'WPA'
        elif 'IE: IEEE 802.11i/WPA2' in line or 'WPA2' in line:
            current['encryption'] = 'WPA2'
        elif 'RSN:' in line:
            if current['encryption'] not in ('WPA2', 'WPA3'):
                current['encryption'] = 'WPA2'
        elif 'WPA3' in line or 'SAE' in line:
            current['encryption'] = 'WPA3'
        elif 'PMF' in line or 'Protected Management Frames' in line:
            current['pmf'] = True
        elif 'IE: WPS' in line or 'WPS' in line:
            current['wps'] = True
    if current:
        networks.append(current)
    return networks


def parse_nmcli(output):
    networks = []
    for line in output.splitlines():
        parts = [p.strip() for p in line.split(':') if p.strip()]
        if len(parts) < 5:
            continue
        ssid, bssid, channel, signal, security = parts[:5]
        try:
            signal_val = int(signal)
        except ValueError:
            signal_val = None
        networks.append({
            'ssid': ssid or '<Hidden>',
            'bssid': bssid,
            'channel': int(channel) if channel.isdigit() else None,
            'signal': signal_val,
            'encryption': security or 'Unknown',
            'vendor': vendor_from_bssid(bssid),
            'wps': 'WPS' in security,
            'pmf': 'PMF' in security or 'WPA3' in security,
            'last_seen': datetime.utcnow().isoformat() + 'Z'
        })
    return networks


def parse_netsh_wlan(output):
    networks = []
    current_ssid = None
    current_ssid_encryption = 'Unknown'
    current_network = None

    for raw_line in output.splitlines():
        line = raw_line.strip()

        ssid_match = re.match(r'^SSID\s+\d+\s+:\s+(.+)$', line)
        if ssid_match:
            if current_network:
                networks.append(current_network)
            current_ssid = ssid_match.group(1).strip()
            current_ssid_encryption = 'Unknown'
            current_network = None
            continue

        if current_ssid is None:
            continue

        auth_match = re.match(r'^Authentication\s+:\s+(.+)$', line)
        if auth_match:
            auth = auth_match.group(1).strip()
            if 'WPA3' in auth:
                current_ssid_encryption = 'WPA3'
            elif 'WPA2' in auth:
                current_ssid_encryption = 'WPA2'
            elif 'WPA' in auth:
                current_ssid_encryption = 'WPA'
            elif 'WEP' in auth:
                current_ssid_encryption = 'WEP'
            elif 'Open' in auth:
                current_ssid_encryption = 'Open'
            continue

        bssid_match = re.match(r'^BSSID\s+\d+\s+:\s+([0-9A-Fa-f:]{17})$', line)
        if bssid_match:
            if current_network:
                networks.append(current_network)
            current_network = {
                'ssid': current_ssid if current_ssid != '<Hidden>' else '<Hidden>',
                'bssid': bssid_match.group(1).upper(),
                'channel': None,
                'signal': None,
                'encryption': current_ssid_encryption,
                'vendor': 'Unknown',
                'wps': False,
                'pmf': False,
                'last_seen': datetime.utcnow().isoformat() + 'Z'
            }
            current_network['vendor'] = vendor_from_bssid(current_network['bssid'])
            continue

        if current_network is None:
            continue

        signal_match = re.match(r'^Signal\s+:\s+(\d+)%', line)
        if signal_match:
            percent = int(signal_match.group(1))
            current_network['signal'] = int(-100 + (percent / 2))
            continue

        channel_match = re.match(r'^Channel\s+:\s+(\d+)$', line)
        if channel_match:
            current_network['channel'] = int(channel_match.group(1))
            continue

    if current_network:
        networks.append(current_network)

    return networks


def scan_networks(interface='wlan0'):
    if platform.system() == 'Windows':
        try:
            output = _run_command(['netsh', 'wlan', 'show', 'networks', 'mode=bssid'])
            return parse_netsh_wlan(output)
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return []

    try:
        output = _run_command(['iwlist', interface, 'scanning'])
        networks = parse_iwlist(output)
        if networks:
            return networks
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        pass

    try:
        output = _run_command(['nmcli', '-f', 'SSID,BSSID,CHAN,SIGNAL,SECURITY', 'device', 'wifi', 'list'])
        return parse_nmcli(output)
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return []


def _get_windows_ap_bssid():
    try:
        output = _run_command(['netsh', 'wlan', 'show', 'interfaces'])
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith('AP BSSID') or stripped.startswith('BSSID'):
                parts = stripped.split(':', 1)
                if len(parts) == 2:
                    return parts[1].strip().upper()
    except Exception:
        pass
    return None


def _get_windows_arp_table():
    table = {}
    our_mac = None
    try:
        iface_output = _run_command(['netsh', 'wlan', 'show', 'interfaces'])
        for line in iface_output.splitlines():
            stripped = line.strip()
            if stripped.startswith('Physical address'):
                parts = stripped.split(':', 1)
                if len(parts) == 2:
                    our_mac = parts[1].strip().upper().replace('-', ':')
    except Exception:
        pass

    try:
        output = _run_command(['arp', '-a'])
    except Exception:
        return table, our_mac

    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or 'Internet Address' in stripped or '---' in stripped:
            continue
        parts = re.split(r'\s+', stripped)
        if len(parts) >= 3:
            ip = parts[0]
            mac_raw = parts[1].upper().replace('-', ':')
            mac_type = parts[2].lower() if len(parts) >= 3 else ''

            mac_pattern = re.match(r'^([0-9A-F]{2}:){5}[0-9A-F]{2}$', mac_raw)
            if not mac_pattern:
                continue
            if mac_type != 'dynamic':
                continue
            if ip.startswith('224.') or ip.startswith('239.') or ip.endswith('.255'):
                continue
            if our_mac and mac_raw == our_mac:
                continue

            table[mac_raw] = ip

    return table, our_mac


def _get_windows_arp_clients():
    table, _ = _get_windows_arp_table()
    return list(table.keys())


def get_clients(interface='wlan0'):
    if platform.system() == 'Windows':
        ap_bssid = _get_windows_ap_bssid()
        if not ap_bssid:
            return {}

        arp_clients = _get_windows_arp_clients()
        if arp_clients:
            return {ap_bssid: arp_clients}
        return {}

    try:
        output = _run_command(['iw', 'dev', interface, 'station', 'dump'])
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {}

    clients = {}
    current_bssid = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith('Station '):
            mac = line.split()[1]
            current_bssid = 'unknown'
            clients.setdefault(current_bssid, []).append(mac)
        elif current_bssid and line.startswith('associated with'):
            parts = line.split()
            if len(parts) >= 3:
                current_bssid = parts[-1]
                clients.setdefault(current_bssid, [])
    return clients


def evaluate_network_risk(net, all_networks=None):
    score = 0
    vulnerabilities = []

    enc = str(net.get('encryption', '')).upper()
    if 'OPEN' in enc or 'NONE' in enc or enc == '':
        score += 40
        vulnerabilities.append("Unencrypted Open Wi-Fi network (susceptible to eavesdropping & MITM attacks)")
    elif 'WEP' in enc:
        score += 55
        vulnerabilities.append("Legacy WEP encryption detected (trivially crackable in minutes)")
    elif 'WPA1' in enc or 'TKIP' in enc:
        score += 30
        vulnerabilities.append("Weak WPA1/TKIP cipher enabled (vulnerable to Beck-Taws & ChopChop attacks)")
    elif 'WPA2' in enc:
        score += 10
    elif 'WPA3' in enc or 'SAE' in enc:
        score += 0

    if net.get('wps'):
        score += 20
        vulnerabilities.append("WPS (Wi-Fi Protected Setup) enabled (vulnerable to Pixie Dust / bruteforce attacks)")

    if net.get('pmf') is False and 'OPEN' not in enc:
        score += 10
        vulnerabilities.append("Protected Management Frames (PMF/802.11w) disabled (vulnerable to Deauth attacks)")

    ssid = net.get('ssid', '')
    if not ssid or ssid.strip() == '' or '<hidden>' in ssid.lower():
        score += 10
        vulnerabilities.append("Hidden SSID detected (client probe leakage & fake AP bait risk)")

    if all_networks:
        matching_ssid = [
            n for n in all_networks
            if n.get('ssid') == ssid and n.get('bssid') != net.get('bssid') and ssid and '<hidden' not in ssid.lower()
        ]
        if matching_ssid:
            score += 35
            vulnerabilities.append(f"Rogue AP / Evil Twin suspect: Multiple APs broadcasting identical SSID '{ssid}' with differing BSSIDs")

    score = min(100, max(0, score))

    if score >= 70:
        tier = 'CRITICAL'
    elif score >= 50:
        tier = 'HIGH'
    elif score >= 30:
        tier = 'MEDIUM'
    elif score >= 15:
        tier = 'LOW'
    else:
        tier = 'SAFE'

    return {
        'score': score,
        'tier': tier,
        'vulnerabilities': vulnerabilities
    }


def analyze_alerts(networks):
    alerts = []
    for net in networks:
        risk = evaluate_network_risk(net, all_networks=networks)
        net['risk_score'] = risk['score']
        net['risk_tier'] = risk['tier']
        net['vulnerabilities'] = risk['vulnerabilities']

        if risk['tier'] in ('CRITICAL', 'HIGH'):
            for vuln in risk['vulnerabilities']:
                alerts.append({
                    'type': 'warning' if risk['tier'] == 'HIGH' else 'danger',
                    'message': f"[{risk['tier']}] {net['ssid'] or net['bssid']}: {vuln}"
                })
        elif risk['tier'] == 'MEDIUM':
            for vuln in risk['vulnerabilities']:
                alerts.append({
                    'type': 'info',
                    'message': f"[{risk['tier']}] {net['ssid'] or net['bssid']}: {vuln}"
                })

    if not alerts:
        alerts.append({'type': 'info', 'message': 'No security alerts detected'})
    return alerts


def get_system_info(interface='wlan0'):
    info = {
        'hostname': platform.node(),
        'platform': platform.platform(),
        'python_version': f"{platform.python_version()}",
        'interface': interface,
        'networks_cached': 0,
        'memory_passwords': 0,
    }
    return info

