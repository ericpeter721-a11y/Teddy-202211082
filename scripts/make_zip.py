#!/usr/bin/env python3
"""Create a zip archive of the project folder.
"""
import shutil
from pathlib import Path

src = Path(r"C:/Users/Donal/wifi-auditor")
if not src.exists():
    print("Source folder not found:", src)
    raise SystemExit(1)

dst = Path(r"C:/Users/Donal/wifi-auditor.zip")
if dst.exists():
    dst.unlink()

# base_name should be path without extension
base_name = str(src)
archive_path = shutil.make_archive(base_name, 'zip', root_dir=str(src))
print('Created archive:', archive_path)
print('Size bytes:', Path(archive_path).stat().st_size)
