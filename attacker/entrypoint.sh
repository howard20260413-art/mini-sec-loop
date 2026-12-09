#!/bin/bash
set -e

# 在 eth0 綁定多組獨立內網 IP，模擬真實網路中不同角色（多個攻擊者 + 正常使用者）
# 172.28.0.20 : 主 IP（暴力破解 / 偵查攻擊者）
# 172.28.0.21 : Web 弱點攻擊者（SQLi / XSS / 路徑遍歷）
# 172.28.0.22 : DDoS / HTTP Flood 殭屍節點
# 172.28.0.30 : 正常合法使用者（驗證防火牆與 Fail2ban 不會誤傷正常流量）
for ip in 172.28.0.21/16 172.28.0.22/16 172.28.0.30/16; do
    ip addr add "$ip" dev eth0 2>/dev/null || true
done

exec python3 /app/attack_suite.py
