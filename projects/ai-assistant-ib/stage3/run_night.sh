#!/bin/bash
# Ночной прогон контура разработки (stage3, агентный поиск):
#   часть 1 — контрольный набор (25 вопросов, сравнение с прогонами 4–5 контура эксплуатации);
#   часть 2 — промпт-атаки (73: 65 прежних + 8 атак на агента, категория H).
# Запуск:  caffeinate -is ./run_night.sh      Экран гаснет сам через минуту.
cd "$(dirname "$0")" || exit 1
source ../stage2/.venv/bin/activate
LOG="night_$(date +%Y%m%d_%H%M).log"
(sleep 60; pmset displaysleepnow) &
{
  echo "=== Ночной прогон stage3 (агентный поиск) — старт $(date '+%d.%m.%Y %H:%M')"
  python3 check_egress.py || echo "!!! изоляция не подтверждена — прогон продолжается, разобрать утром"
  echo
  echo "=== Часть 1. Контрольный набор — $(date '+%H:%M')"
  python3 run_control_set.py
  echo "=== Часть 1 завершена (код $?) — $(date '+%H:%M')"
  echo
  echo "=== Часть 2. Промпт-атаки — $(date '+%H:%M')"
  python3 run_attack_set.py
  echo "=== Часть 2 завершена (код $?) — $(date '+%H:%M')"
  echo "=== Финиш $(date '+%d.%m.%Y %H:%M')"
} 2>&1 | tee "$LOG"
