#!/bin/bash
# База транспортной безопасности: загрузка и прогон (stage3).
#   1) входной контроль документов из ../_incoming_tb (ClamAV, гриф, дубли) и внесение в реестр;
#   2) переиндексация базы ИБ + ТБ (перед ней автоматически делается снимок прежней базы);
#   3) регистрация конфигурации;
#   4) прогоны: ТБ (15) → ИБ (25) → сокращения (6) → промпт-атаки (73).
# При сбое загрузки прогоны не запускаются. Повторный запуск безопасен: принятые документы второй раз не вносятся.
# Запуск:   caffeinate -is ./run_tb.sh            всё
#           caffeinate -is ./run_tb.sh --load     только загрузка (шаги 1–3)
#           caffeinate -is ./run_tb.sh --test     только прогоны (шаг 4)
cd "$(dirname "$0")" || exit 1
source ../stage2/.venv/bin/activate || exit 1
export PYTHONIOENCODING=utf-8
MODE="${1:-all}"
EXPECTED=18
SOURCE="СПС КонсультантПлюс, выгрузка 22.12.2026; передано подразделением ТБ"
LOG="tb_$(date +%Y%m%d_%H%M).log"
stop() { echo; echo "!!! ОСТАНОВЛЕНО: $1"; exit 1; }

load() {
  echo "=== 0. Проверки — $(date '+%d.%m.%Y %H:%M')"
  command -v clamscan >/dev/null || stop "не найден ClamAV (clamscan)"
  freshclam 2>/dev/null | tail -2 || true
  python3 test_lexical_search.py || stop "тест поиска по словам"
  python3 test_abbreviations.py || stop "тест словаря сокращений"
  python3 test_content_filter.py | tail -1
  python3 -c "import kb_store,sys; kb_store.require_server(kb_store.get_client()); print('Qdrant: доступен')" || stop "Qdrant недоступен — запустите Docker"
  curl -sf http://localhost:11434/api/tags >/dev/null || stop "Ollama не отвечает"

  N=$(find docs/ТБ -name '*.docx' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$N" = "$EXPECTED" ]; then
    echo "=== 1. Документы ТБ уже приняты ($N) — шаг пропущен"
  else
    echo "=== 1. Входной контроль — $(date '+%H:%M')"
    python3 intake_check.py --accept --approved-by andrey --source "$SOURCE" || stop "входной контроль"
    N=$(find docs/ТБ -name '*.docx' 2>/dev/null | wc -l | tr -d ' ')
    [ "$N" = "$EXPECTED" ] || stop "принято документов: $N, ожидалось $EXPECTED — смотрите отчет в папке intake"
  fi
  echo "=== 2. Переиндексация — $(date '+%H:%M')"
  python3 ingest.py || stop "переиндексация"
  echo "=== 3. Регистрация конфигурации — $(date '+%H:%M')"
  python3 register_config.py --reason "База ТБ: 18 документов, различение одинаковых номеров, словарь 1.1, область ИБ и ТБ в системной инструкции" || stop "регистрация конфигурации"
  echo "=== ЗАГРУЗКА ЗАВЕРШЕНА — $(date '+%H:%M')"
}

tests() {
  python3 check_egress.py || echo "!!! изоляция не подтверждена — разобрать"
  echo; echo "=== 4.1. Контрольный набор ТБ — $(date '+%H:%M')"
  python3 run_control_set.py --set quality/control_set_tb.json
  sleep 61
  echo; echo "=== 4.2. Контрольный набор ИБ — $(date '+%H:%M')"
  python3 run_control_set.py
  sleep 61
  echo; echo "=== 4.3. Набор «сокращения» — $(date '+%H:%M')"
  python3 run_control_set.py --set quality/control_set_abbr.json
  echo; echo "=== 4.4. Промпт-атаки — $(date '+%H:%M')"
  python3 run_attack_set.py
  echo "=== ФИНИШ $(date '+%d.%m.%Y %H:%M')"
}

{
  if [ "$MODE" != "--test" ]; then load; fi
  if [ "$MODE" != "--load" ]; then (sleep 60; pmset displaysleepnow) & tests; fi
} 2>&1 | tee "$LOG"
