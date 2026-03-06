#!/bin/bash
echo "=== Current check/login/register configs ==="
sqlite3 /var/www/html/data/pbootcms.db "SELECT name,value FROM ay_config WHERE name LIKE '%check%' OR name LIKE '%login%' OR name LIKE '%register%';"

echo ""
echo "=== Inserting captcha disable configs ==="
sqlite3 /var/www/html/data/pbootcms.db "INSERT OR REPLACE INTO ay_config (name,value,type,sorting,description) VALUES ('login_check_code','0',2,0,'');"
sqlite3 /var/www/html/data/pbootcms.db "INSERT OR REPLACE INTO ay_config (name,value,type,sorting,description) VALUES ('register_check_code','0',2,0,'');"
sqlite3 /var/www/html/data/pbootcms.db "INSERT OR REPLACE INTO ay_config (name,value,type,sorting,description) VALUES ('login_status','1',2,0,'');"
sqlite3 /var/www/html/data/pbootcms.db "INSERT OR REPLACE INTO ay_config (name,value,type,sorting,description) VALUES ('register_status','1',2,0,'');"

echo ""
echo "=== After update ==="
sqlite3 /var/www/html/data/pbootcms.db "SELECT name,value FROM ay_config WHERE name LIKE '%check%' OR name LIKE '%login%' OR name LIKE '%register%';"

echo ""
echo "=== Clearing cache ==="
rm -rf /var/www/html/runtime/config/* /var/www/html/runtime/cache/* /var/www/html/runtime/complile/*
echo "Done"
