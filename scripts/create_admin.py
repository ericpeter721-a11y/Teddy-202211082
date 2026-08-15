"""Create an admin user in the app SQLite database.
Usage: python scripts/create_admin.py --username admin --password secret
If not provided, reads ADMIN_USERNAME/ADMIN_PASSWORD from environment.
"""
import os
import argparse

from app import main
from models import db, User

app = main.app

parser = argparse.ArgumentParser()
parser.add_argument('--username', '-u')
parser.add_argument('--password', '-p')
args = parser.parse_args()

username = args.username or os.environ.get('ADMIN_USERNAME', 'admin')
password = args.password or os.environ.get('ADMIN_PASSWORD', 'admin123')

with app.app_context():
    db.create_all()
    existing = User.query.filter_by(username=username).first()
    if existing:
        print('User already exists:', username)
    else:
        u = User(username=username)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        print('Created admin user', username)
