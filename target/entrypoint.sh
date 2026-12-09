#!/bin/bash
set -e

mkdir -p /var/log/app
touch /var/log/app/access.log /var/log/app/fail2ban.log

echo "[entrypoint] 啟動 Fail2ban ..."
service fail2ban start || fail2ban-client -x start

echo "[entrypoint] 啟動 FastAPI 靶機網站 ..."
exec python3 -m uvicorn app:app --host 0.0.0.0 --port 8000
