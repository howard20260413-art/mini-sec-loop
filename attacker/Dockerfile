FROM python:3.12-slim

# 安裝 iproute2 以在單一容器介面綁定多組真實內網 IP（IP Aliasing）
RUN apt-get update && apt-get install -y iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY attack_suite.py entrypoint.sh /app/
RUN sed -i '1s/^\xef\xbb\xbf//; s/\r$//' /app/entrypoint.sh && chmod +x /app/entrypoint.sh

ENTRYPOINT ["/app/entrypoint.sh"]
