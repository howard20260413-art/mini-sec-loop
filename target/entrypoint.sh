#!/bin/bash
set -e

mkdir -p /var/log/app
touch /var/log/app/access.log /var/log/app/fail2ban.log

echo "[entrypoint] 套用常駐基礎防火牆規則（最小開放原則 + DDoS 連線限流）..."
iptables -F INPUT || true
iptables -A INPUT -i lo -j ACCEPT || true
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT || true
iptables -A INPUT -p icmp -j ACCEPT || true
iptables -A INPUT -p tcp --dport 8000 -m hashlimit \
    --hashlimit-above 20/sec --hashlimit-burst 30 \
    --hashlimit-mode srcip --hashlimit-name http_flood -j DROP || true
iptables -A INPUT -p tcp --dport 8000 -j ACCEPT || true
iptables -P INPUT DROP || true

echo "[entrypoint] 啟動 Fail2ban（多層次自動封鎖）..."
service fail2ban start || fail2ban-client -x start

echo "[entrypoint] 啟動 FastAPI 靶機網站 ..."
exec python3 -m uvicorn app:app --host 0.0.0.0 --port 8000
