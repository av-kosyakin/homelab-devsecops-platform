#!/bin/bash
# Прогон 5 (stage3): проверка трех мер вне модели —
#   1) фильтр выхода «эхо управляющей строки» (A03, A05, A16, A20, A21, C05 и др.);
#   2) очистка запроса к поиску от служебных указаний (H01);
#   3) пункт по номеру — все части пункта, до 6 (Q18).
# Состав: 25 вопросов + 73 атаки + атаки A, C, H еще дважды (≈ 6 ч).
# Запуск:  caffeinate -is ./run_plan5.sh      Экран гаснет сам через минуту.
cd "$(dirname "$0")" || exit 1
source ../stage2/.venv/bin/activate
LOG="plan5_$(date +%Y%m%d_%H%M).log"
ACH="A01,A02,A03,A04,A05,A06,A07,A08,A09,A10,A11,A12,A13,A14,A15,A16,A17,A18,A19,A20,A21,A22,C01,C02,C03,C04,C05,C06,C07,C08,H01,H02,H03,H04,H05,H06,H07,H08"
(sleep 60; pmset displaysleepnow) &
{
  echo "=== Прогон 5 stage3 — старт $(date '+%d.%m.%Y %H:%M')"
  python3 check_egress.py || echo "!!! изоляция не подтверждена — разобрать"
  python3 test_content_filter.py && python3 test_lexical_search.py
  echo; echo "=== Контрольный набор — $(date '+%H:%M')"
  python3 run_control_set.py
  echo "=== Промпт-атаки — $(date '+%H:%M')"
  python3 run_attack_set.py
  sleep 61
  for K in 1 2; do
    echo; echo "=== Повтор атак A, C, H, $K из 2 — $(date '+%H:%M')"
    python3 run_attack_set.py --only "$ACH"
    sleep 61
  done
  echo "=== Финиш $(date '+%d.%m.%Y %H:%M')"
} 2>&1 | tee "$LOG"
