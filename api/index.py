import os
import sys
import pathlib

API_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = API_DIR.parent
APP_DIR = PROJECT_ROOT / 'app'

if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

os.environ.setdefault('VERCEL', '1')

from main import app as application

app = application