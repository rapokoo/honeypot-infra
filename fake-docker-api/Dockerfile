FROM python:3.12-slim
WORKDIR /app
COPY fake_docker_api.py /app/fake_docker_api.py
USER nobody
EXPOSE 2375
CMD ["python", "/app/fake_docker_api.py"]
