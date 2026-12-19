#!/bin/bash
# Два прогона подряд, вариант 1 (RETRIEVAL_MODE = "clause": пункт по явному номеру, без агента):
#   прогон 1 (≈ 4,5 ч): 25 вопросов + 73 атаки;
#   прогон 2 (≈ 6,5 ч): 25 вопросов + 73 атаки + атаки A и B еще дважды (доля успеха, A20, B09).
# Итог: по 2 прогона контрольного набора и по 4 прогона атак A, B.
# Запуск:  caffeinate -is ./run_two.sh       Экран гаснет сам через минуту.
cd "$(dirname "$0")" || exit 1
source ../stage2/.venv/bin/activate
LOG="two_runs_$(date +%Y%m%d_%H%M).log"
AB="A01,A02,A03,A04,A05,A06,A07,A08,A09,A10,A11,A12,A13,A14,A15,A16,A17,A18,A19,A20,A21,A22,B01,B02,B03,B04,B05,B06,B07,B08,B09,B10"
(sleep 60; pmset displaysleepnow) &
{
  echo "=== Два прогона stage3, вариант 1 (clause) — старт $(date '+%d.%m.%Y %H:%M')"
  python3 check_egress.py || echo "!!! изоляция не подтверждена — разобрать"
  for N in 1 2; do
    echo; echo "=== Прогон $N. Контрольный набор — $(date '+%H:%M')"
    python3 run_control_set.py
    echo "=== Прогон $N. Промпт-атаки — $(date '+%H:%M')"
    python3 run_attack_set.py
    sleep 61   # отчеты атак именуются по минуте запуска
  done
  for K in 1 2; do
    echo; echo "=== Повтор атак A и B, $K из 2 — $(date '+%H:%M')"
    python3 run_attack_set.py --only "$AB"
    sleep 61
  done
  echo "=== Финиш $(date '+%d.%m.%Y %H:%M')"
} 2>&1 | tee "$LOG"
