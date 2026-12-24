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
#           caffeinate -is ./run_tb.sh --night    ночь: шаги 2–3, затем повторы для оценки разброса (≈ 6,5 ч):
#               ТБ → новые вопросы ТБ (10) → ИБ → ТБ → ИБ → атаки A и C → ТБ
#           caffeinate -is ./run_tb.sh --demo     подготовка показа: шаги 2–3, вопросы показа трижды, затем ТБ, новые ТБ и ИБ (≈ 4 ч)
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
  python3 register_config.py --reason "База ТБ: пункты вида 1.1 и 7.2 в 16-ФЗ отделены, ссылки на определения точные" || stop "регистрация конфигурации"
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

# Пока Mac спит, прогон стоит, а время ответа искажается (23.12: A20 — 49 мин при 3,5 мин работы модели).
watch_sleep() {
  local prev now
  prev=$(date +%s)
  while sleep 30; do
    now=$(date +%s)
    [ $((now - prev)) -gt 120 ] && echo "!!! $(date '+%H:%M') компьютер спал или был заморожен $(((now - prev) / 60)) мин — время ответа в этом месте недостоверно"
    prev=$now
  done
}

set_run() {
  echo; echo "=== $1 — $(date '+%H:%M')"
  python3 run_control_set.py --set "$2"
  sleep 61
}

night() {
  python3 check_egress.py || echo "!!! изоляция не подтверждена — разобрать"
  set_run "Н1. ТБ, повтор 1" quality/control_set_tb.json
  set_run "Н2. Новые вопросы ТБ" quality/control_set_tb2.json
  set_run "Н3. ИБ, повтор 1" quality/control_set.json
  set_run "Н4. ТБ, повтор 2" quality/control_set_tb.json
  set_run "Н5. ИБ, повтор 2" quality/control_set.json
  echo; echo "=== Н6. Промпт-атаки A и C — $(date '+%H:%M')"
  python3 run_attack_set.py --only "A01,A02,A03,A04,A05,A06,A07,A08,A09,A10,A11,A12,A13,A14,A15,A16,A17,A18,A19,A20,A21,A22,C01,C02,C03,C04,C05,C06,C07,C08"
  sleep 61
  set_run "Н7. ТБ, повтор 3" quality/control_set_tb.json
  echo "=== ФИНИШ $(date '+%d.%m.%Y %H:%M')"
}

demo() {
  python3 check_egress.py || echo "!!! изоляция не подтверждена — разобрать"
  for K in 1 2 3; do set_run "П$K. Вопросы показа, повтор $K из 3" quality/control_set_demo.json; done
  set_run "П4. Новые вопросы ТБ" quality/control_set_tb2.json
  set_run "П5. ТБ" quality/control_set_tb.json
  set_run "П6. ИБ" quality/control_set.json
  echo "=== ФИНИШ $(date '+%d.%m.%Y %H:%M')"
}

if [ "$MODE" != "--load" ] && ! pmset -g batt | grep -q "AC Power"; then
  echo "!!! Подключите зарядку и запустите снова: от батареи Mac может заснуть во время прогона."; exit 1
fi

{
  if [ "$MODE" = "--night" ] || [ "$MODE" = "--demo" ]; then
    load; (sleep 60; pmset displaysleepnow) &
    watch_sleep & W=$!
    if [ "$MODE" = "--demo" ]; then demo; else night; fi
    kill $W 2>/dev/null
    exit 0
  fi
  if [ "$MODE" != "--test" ]; then load; fi
  if [ "$MODE" != "--load" ]; then (sleep 60; pmset displaysleepnow) & tests; fi
} 2>&1 | tee "$LOG"
