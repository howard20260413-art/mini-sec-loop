#!/bin/bash
set -e
ip addr add 172.28.0.21/16 dev eth0 2>/dev/null || true
ip addr add 172.28.0.22/16 dev eth0 2>/dev/null || true
ip addr add 172.28.0.30/16 dev eth0 2>/dev/null || true
exec python3 /app/attack_suite.py
