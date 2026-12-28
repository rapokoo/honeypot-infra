#!/usr/bin/env bash
# Разворачивает honeypot-инфраструктуру на ВМ/VPS:
#   1) готовит каталоги логов под непривилегированных пользователей контейнеров;
#   2) собирает и запускает Cowrie, fake-docker-api, fake-web-admin;
#   3) применяет iptables-изоляцию honeynet (scripts/isolate.sh).
#
# Запуск (от root):  sudo bash scripts/deploy.sh
# Повторный запуск безопасен: контейнеры пересоздаются, логи не удаляются.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] Запусти от root: sudo bash $0" >&2
  exit 1
fi

COMPOSE=(docker compose -p honeypot-infra -f "$ROOT/docker-compose.yml" --project-directory "$ROOT")

echo "[1/3] Подготовка каталогов..."
bash "$ROOT/scripts/prepare.sh"

echo "[2/3] Сборка и запуск контейнеров..."
# COMPOSE_PROFILES не нужен: analyzer запускается отдельно через --profile analysis
"${COMPOSE[@]}" up -d --build

echo "[*] Ожидание готовности Cowrie (порт 2222)..."
for _ in $(seq 1 30); do
  if "${COMPOSE[@]}" ps --status running --services 2>/dev/null | grep -qx cowrie; then
    sleep 2
    break
  fi
  sleep 1
done

echo "[3/3] Изоляция honeynet..."
bash "$ROOT/scripts/isolate.sh"

echo
echo "[+] Статус контейнеров:"
"${COMPOSE[@]}" ps
