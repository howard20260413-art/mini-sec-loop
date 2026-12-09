#!/bin/bash
set -e

mkdir -p /var/log/app
touch /var/log/app/access.log /var/log/app/fail2ban.log

echo "[entrypoint] 憟撣賊??箇??脩?????撠??曉???+ DDoS ?????嚗?.."
iptables -F INPUT || true
iptables -A INPUT -i lo -j ACCEPT || true
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT || true
iptables -A INPUT -p icmp -j ACCEPT || true
iptables -A INPUT -p tcp --dport 8000 -m hashlimit \
    --hashlimit-above 20/sec --hashlimit-burst 30 \
    --hashlimit-mode srcip --hashlimit-name http_flood -j DROP || true
iptables -A INPUT -p tcp --dport 8000 -j ACCEPT || true
iptables -P INPUT DROP || true

echo "[entrypoint] ?? Fail2ban嚗?撅斗活?芸?撠?嚗?.."
service fail2ban start || fail2ban-client -x start

echo "[entrypoint] ?? FastAPI ?嗆?蝬脩? ..."
exec python3 -m uvicorn app:app --host 0.0.0.0 --port 8000
