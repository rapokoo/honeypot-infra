FROM python:3.12-slim
WORKDIR /app
COPY fake_web_admin.py /app/fake_web_admin.py
USER nobody
EXPOSE 8080
CMD ["python", "/app/fake_web_admin.py"]
