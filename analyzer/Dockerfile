FROM python:3.12-slim
WORKDIR /app
COPY attck_mapper.py /app/attck_mapper.py
ENTRYPOINT ["python", "/app/attck_mapper.py"]
CMD ["--cowrie-dir", "/data/logs/cowrie", "--dockerapi-log", "/data/logs/dockerapi/dockerapi.jsonl", "--webadmin-log", "/data/logs/webadmin/webadmin.jsonl", "--out-dir", "/data/reports"]
