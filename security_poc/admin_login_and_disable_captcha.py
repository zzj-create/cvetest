# -*- coding: utf-8 -*-
"""Login to admin panel and disable captcha for member login/register"""
import requests
import re
import hashlib
import sys

BASE = "http://localhost:8888"
S = requests.Session()
S.proxies = {"http": None, "https": None}
S.trust_env = False
S.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"

# Step 1: Get admin login page
r = S.get(f"{BASE}/admin.php", timeout=10)
print(f"Admin login page: HTTP {r.status_code}")

m = re.search(r'name="formcheck"\s+value="([^"]+)"', r.text)
if not m:
    m = re.search(r'formcheck.*?value="([^"]+)"', r.text)
formcheck = m.group(1) if m else ""
print(f"formcheck token: {formcheck}")

# Step 2: Try login with default credentials
passwords = ["admin", "123456", "admin888", ""]
for pwd in passwords:
    data = {"username": "admin", "password": pwd, "formcheck": formcheck}
    r2 = S.post(f"{BASE}/admin.php?p=/admin/Index/login", data=data, timeout=10)
    print(f"\nTrying password '{pwd}': HTTP {r2.status_code}, len={len(r2.text)}")
    body = r2.text[:400]
    print(f"  Response: {body}")

    if "code" in body:
        import json
        try:
            j = json.loads(r2.text)
            if j.get("code") == 1:
                print(f"\n[!!!] LOGIN SUCCESS with password: {pwd}")
                print(f"  Redirect: {j.get('tourl', '')}")

                # Step 3: Disable captcha
                # Access config page
                config_url = f"{BASE}/admin.php?p=/admin/Config/index"
                r3 = S.get(config_url, timeout=10)
                print(f"\nConfig page: HTTP {r3.status_code}")

                # Try to disable member login captcha
                m2 = re.search(r'name="formcheck"\s+value="([^"]+)"', r3.text)
                fc2 = m2.group(1) if m2 else formcheck

                # Try to set login_check_code to 0
                cfg_data = {
                    "formcheck": fc2,
                    "login_check_code": "0",
                    "register_check_code": "0",
                    "message_check_code": "0",
                    "comment_check_code": "0",
                    "login_status": "1",
                    "register_status": "1",
                }
                r4 = S.post(f"{BASE}/admin.php?p=/admin/Config/index", data=cfg_data, timeout=10)
                print(f"Set config: HTTP {r4.status_code}, body={r4.text[:200]}")

                sys.exit(0)
        except json.JSONDecodeError:
            pass

    if "home" in body.lower() or "ucenter" in body.lower():
        print(f"\n[!!!] Appears logged in with password: {pwd}")
        sys.exit(0)

print("\n[-] Could not login with default passwords")
print("    Manually login at http://localhost:8888/admin.php and disable captcha")
print("    Or use SQLite directly to check admin password")

# Step 4: Check the SQLite db directly
print("\n[*] Checking admin password hash from SQLite DB...")
try:
    import sqlite3
    db = sqlite3.connect("data/pbootcms.db")
    cur = db.execute("SELECT username, password FROM ay_user LIMIT 5")
    rows = cur.fetchall()
    for row in rows:
        print(f"    User: {row[0]}, Hash: {row[1]}")
    db.close()
except Exception as e:
    print(f"    DB error: {e}")
