# Набор «Эксперимент 1»: фоновый трафик интернет-ботов

> **Статус набора.** Синтетические данные, не наблюдения за реальным интернетом: стенд на публичном VPS не разворачивался. IP-адреса взяты из документационных диапазонов RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`); в `manifest.json` сохранено предупреждение о синтетическом наборе. Набор сформирован `scripts/generate_synthetic_exp1.py` (seed `20261226`) как модель 72-часового Эксперимента 1. Отчёт: [`reports/REPORT_EXP1_SIMULATION.md`](../../reports/REPORT_EXP1_SIMULATION.md).

## Параметры набора

| Параметр | Значение |
|---|---|
| Окно | 72 часа: 20.12.2026 00:00 UTC — 23.12.2026 00:00 UTC |
| Фактический разброс меток | 20.12.2026 00:00:44Z — 22.12.2026 22:03:02Z |
| Адрес стенда в логах | `203.0.113.10` |
| Сенсор Cowrie | `b4e1c9a7f2d3`, UUID `6f1d0d9e-8b3c-4a61-9d67-2f6e8a1c4b77` |
| Сырых записей всего | **1 132** |
| Cowrie (`logs/cowrie/cowrie.json`) | **940** записей, 128 SSH-сессий, 24 IP |
| Fake Docker API (`logs/dockerapi/dockerapi.jsonl`) | **71** запись, 12 IP |
| Fake Web Admin (`logs/webadmin/webadmin.jsonl`) | **121** запись, 18 IP |
| Уникальных IP всего | **50** |
| Формат | Совместим с `analyzer/attck_mapper.py` |

### Профили активности

- **Cowrie:** 126 неуспешных SSH-сессий (529 событий
  `cowrie.login.failed`, логины `root`, `admin`, `ubuntu`, `debian`, `pi` и
  др.); 2 успешных входа по парам из `cowrie-etc/userdb.txt`:
  - `203.0.113.163`: `admin/admin123`, 22.12.2026 02:32:03Z, далее
    `whoami`, `cat /etc/passwd`, `uname -a`, загрузка `kinsing`-подобного
    файла, `chmod 777`, запуск, `rm -rf /tmp/*`, `exit`;
  - `198.51.100.101`: `root/root`, 22.12.2026 11:09:33Z, далее `whoami`,
    `uname -a`, `cat /proc/cpuinfo`, загрузка `xmrig`-подобного файла,
    `chmod +x`, запуск с `stratum+tcp://198.51.100.101:3333`, запись в
    `crontab`, `history -c`, `exit`.
  - Всего 17 событий `cowrie.command.input` и 2 события
    `cowrie.session.file_download` (URL и SHA-256 зафиксированы в логах).
- **Fake Docker API:** 71 запрос — `version_probe` 15, `ping_probe` 9,
  `info_probe` 7, `list_containers` 6, `list_images` 4,
  `create_container_attempt` 7, `start_container_attempt` 7,
  `inspect_container` 5, `image_pull_attempt` 4, `exec_attempt` 3,
  `unknown_get` 2, `unknown_post` 2. Имена контейнеров `worker-xxxx`,
  образы `xmrig/xmrig:latest` и `xmrig:latest`.
- **Fake Web Admin:** 121 запрос — 42 попытки входа (`T1110.001` — 17
  обычных, `T1190` SQLi — 10, path traversal — 7, command injection — 4,
  XSS — 4), 29 обращений к сканерским путям (из них 2 с path traversal в
  пути), 27 просмотров страницы входа, 9 неизвестных GET, 7 неизвестных
  POST, 7 проверок статуса.
- **Пересечения между приманками:** 4 IP встречаются на двух приманках:
  `198.51.100.101` и `203.0.113.163` — Cowrie + веб-админка;
  `192.0.2.34` и `203.0.113.141` — Docker API + веб-админка.

## Результат прогона анализатора

Отчёты в `reports/` получены командой:

```bash
python analyzer/attck_mapper.py \
  --cowrie-dir experiments/synthetic_exp1/logs/cowrie \
  --dockerapi-log experiments/synthetic_exp1/logs/dockerapi/dockerapi.jsonl \
  --webadmin-log experiments/synthetic_exp1/logs/webadmin/webadmin.jsonl \
  --out-dir experiments/synthetic_exp1/reports
```

| Показатель | Значение |
|---|---:|
| Обработано событий анализатором | **747** |
| Сопоставлено с MITRE ATT&CK | **745** (99,73 %) |
| Без техники (`Unmapped`) | **2** (`exit` в двух успешных SSH-сессиях) |
| Уникальных IP-источников | **50** |
| Строк в `attck_summary.csv` | **19** (15 уникальных ID техник; T1190 представлен пятью названиями-вариантами) |
| Уникальных тактик | **9** |

Событий по приманкам в `events.csv`: Cowrie — 555 (из них 553
сопоставлены, 2 `exit` без техники), fake-docker-api — 71, fake-web-admin —
121.

Тактики (по числу сопоставленных событий, всего 745):
Credential Access — 546 (73,29 %), Reconnaissance — 74 (9,93 %),
Discovery — 50 (6,71 %), Initial Access — 38 (5,10 %),
Defense Evasion — 22 (2,95 %), Impact — 7 (0,94 %),
Command and Control — 4 (0,54 %), Execution — 3 (0,40 %),
Persistence — 1 (0,13 %).

Техники (по `attck_summary.csv`): T1110 — 529, T1595.002 — 74,
T1082 — 47, T1610 — 18, T1110.001 — 17, T1190 (все варианты вместе) — 36
(SQLi 10, Path Traversal 9, без уточнения 9, Command Injection 4, XSS 4),
T1496 — 7, T1105 — 4, T1059.004 — 3, T1078 — 2, T1033 — 2, T1222 — 2,
T1070 — 2, T1053.003 — 1, T1087 — 1.

> `top_source_ips.csv` содержит все 50 IP-источников (сумма событий 747),
> поскольку лимит анализатора в 50 строк не превышен.

## Состав каталога

| Путь | Назначение |
|---|---|
| `manifest.json` | Метаданные: seed, окно, количества, предупреждение |
| `logs/cowrie/cowrie.json` | Сырые события Cowrie (JSONL) |
| `logs/dockerapi/dockerapi.jsonl` | Сырые события Docker API |
| `logs/webadmin/webadmin.jsonl` | Сырые события веб-админки |
| `reports/events.csv` | 747 событий с разметкой ATT&CK |
| `reports/attck_summary.csv` | Сводка по техникам (19 строк, 15 ID) |
| `reports/top_source_ips.csv` | Все 50 IP-источников |
| `reports/attck_navigator_layer.json` | Слой для MITRE ATT&CK Navigator |
| `reports/report.md` | Автоматическая сводка анализатора |
| `../../reports/REPORT_EXP1_SIMULATION.md` | Отчёт по Эксперименту 1 |

## Воспроизведение

```powershell
# 1. Сформировать сырые данные
python scripts\generate_synthetic_exp1.py

# 2. Запустить анализатор по логам набора
python analyzer\attck_mapper.py --cowrie-dir experiments\synthetic_exp1\logs\cowrie --dockerapi-log experiments\synthetic_exp1\logs\dockerapi\dockerapi.jsonl --webadmin-log experiments\synthetic_exp1\logs\webadmin\webadmin.jsonl --out-dir experiments\synthetic_exp1\reports
```

Либо в WSL/Linux (из корня проекта):

```bash
python3 scripts/generate_synthetic_exp1.py
python3 analyzer/attck_mapper.py \
  --cowrie-dir experiments/synthetic_exp1/logs/cowrie \
  --dockerapi-log experiments/synthetic_exp1/logs/dockerapi/dockerapi.jsonl \
  --webadmin-log experiments/synthetic_exp1/logs/webadmin/webadmin.jsonl \
  --out-dir experiments/synthetic_exp1/reports
```

Скрипт пишет только в `experiments/synthetic_exp1/` и не изменяет
`logs/` и `reports/` проекта. При повторном запуске на одной и той же ОС
сырые логи и CSV воспроизводятся побайтно; слой Navigator в WSL/Linux
логически идентичен и может отличаться переводом строк (LF вместо CRLF);
`reports/report.md` обновляет время формирования.

## Внешний датасет для сравнения

В качестве источника реальных данных можно использовать, например, открытый
датасет Zenodo
[«Deployment of 160 Cowrie SSH honeypot instances across four distinct
configurations»](https://doi.org/10.5281/zenodo.21260400) (июль 2026:
более 211 млн событий Cowrie, 38 млн SSH-сессий, 214 тыс. уникальных IP).
Он не скачивался: `data_all.zip` — около 19,4 ГБ,
`session_aggregation.jsonl.gz` — около 1,3 ГБ, а схема записей отличается от
схемы нашего стенда и требует отдельного адаптера.
