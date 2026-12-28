# Honeypot lab

Три Docker-приманки: Cowrie (SSH, 2222), эмулятор Docker API (2375) и веб-панель (8080). `analyzer/attck_mapper.py` разбирает их журналы и сопоставляет наблюдаемые действия с MITRE ATT&CK.

## Запуск

Нужны Docker Compose и Python 3. Из корня проекта:

```bash
cp cowrie-etc/userdb.example.txt cowrie-etc/userdb.txt
mkdir -p logs/cowrie logs/dockerapi logs/webadmin downloads reports
docker compose up -d --build
docker compose ps
```

Проверка веб-приманки: `http://localhost:8080/`. Остановить: `docker compose down`.

Анализ журналов:

```bash
docker compose --profile analysis run --rm analyzer
```

Вывод появится в `reports/`.

## Про данные

`run1` — контролируемый лабораторный прогон, не интернет-трафик. `exp1` — сгенерированные записи для проверки повторной обработки; генератор находится в `scripts/generate_synthetic_exp1.py`. Не выдавайте эти записи за реальные атаки.

Запускайте стенд в изолированной среде. Не выставляйте приманки в интернет без отдельной сетевой изоляции. Приватные ключи и журналы в эту папку не включены.
