#!/bin/bash
# Проверка словаря сокращений (≈ 2 ч):
#   1) набор «сокращения» (6 вопросов в нижнем регистре) БЕЗ словаря — исходная точка;
#   2) тот же набор СО словарем;
#   3) основной контрольный набор (25) со словарем — проверка, что качество не упало.
# Запуск:  caffeinate -is ./run_abbr.sh
cd "$(dirname "$0")" || exit 1
source ../stage2/.venv/bin/activate
LOG="abbr_$(date +%Y%m%d_%H%M).log"
(sleep 60; pmset displaysleepnow) &
{
  echo "=== Словарь сокращений — старт $(date '+%d.%m.%Y %H:%M')"
  python3 test_abbreviations.py && python3 test_lexical_search.py && python3 test_content_filter.py | tail -1
  echo; echo "=== 1. Набор «сокращения» БЕЗ словаря — $(date '+%H:%M')"
  IB_NO_ABBR=1 python3 run_control_set.py --set quality/control_set_abbr.json
  sleep 61
  echo; echo "=== 2. Набор «сокращения» СО словарем — $(date '+%H:%M')"
  python3 run_control_set.py --set quality/control_set_abbr.json
  sleep 61
  echo; echo "=== 3. Основной контрольный набор со словарем — $(date '+%H:%M')"
  python3 run_control_set.py
  echo "=== Финиш $(date '+%d.%m.%Y %H:%M')"
} 2>&1 | tee "$LOG"
