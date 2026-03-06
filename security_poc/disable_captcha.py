# -*- coding: utf-8 -*-
import sqlite3

db = sqlite3.connect("data/pbootcms.db")

print("[*] Before:")
cur = db.execute("SELECT name,value FROM ay_config WHERE name LIKE '%check_code%' OR name LIKE '%status%'")
for row in cur.fetchall():
    print(f"    {row[0]} = {row[1]}")

for name in ["login_check_code", "register_check_code", "message_check_code",
             "comment_check_code", "form_check_code", "admin_check_code"]:
    db.execute("UPDATE ay_config SET value='0' WHERE name=?", (name,))

for name in ["login_status", "register_status"]:
    db.execute("UPDATE ay_config SET value='1' WHERE name=?", (name,))

db.commit()

print("\n[+] Captcha disabled, login/register enabled")
print("\n[*] After:")
cur2 = db.execute("SELECT name,value FROM ay_config WHERE name LIKE '%check_code%' OR name LIKE '%status%'")
for row in cur2.fetchall():
    print(f"    {row[0]} = {row[1]}")

db.close()
