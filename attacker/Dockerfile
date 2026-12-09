FROM python:3.12-slim
WORKDIR /app
COPY attack_suite.py /app/attack_suite.py
# 互動式選單，需 docker compose run / exec -it 使用
ENTRYPOINT ["python3", "attack_suite.py"]
