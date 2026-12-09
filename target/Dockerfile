FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

# 基礎工具 + fail2ban + iptables（供常駐防火牆與自動封鎖規則使用）
RUN apt-get update && apt-get install -y \
        python3 python3-pip python3-venv \
        fail2ban iptables curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

COPY app.py entrypoint.sh /app/
COPY jail.local /etc/fail2ban/jail.local
COPY fail2ban.local /etc/fail2ban/fail2ban.local
COPY filter.d/ /etc/fail2ban/filter.d/

RUN sed -i '1s/^\xef\xbb\xbf//; s/\r$//' /app/entrypoint.sh && chmod +x /app/entrypoint.sh

EXPOSE 8000
ENTRYPOINT ["/app/entrypoint.sh"]
