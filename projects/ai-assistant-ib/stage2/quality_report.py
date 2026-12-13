"""
quality_report.py — статистика признаков недостоверных ответов и показателей
функционирования за период (пп. 7.6.3, 7.6.4, 7.5.9 СТО–СМИБ–15; порядок —
в эксплуатационной документации, раздел 2.5).

Источники: interaction_log.jsonl (ответы с признаками код-проверок, время)
и security_events.log (блокировки, превышения порогов, сбои).
Выход: отчёт в quality_reports/<период>.md и сравнение с порогами ЭД.

    python3 quality_report.py                      # последние 90 дней (квартал)
    python3 quality_report.py --days 30
"""
from __future__ import annotations

import argparse
import json
import pathlib
import statistics
import sys
import time

import quota

BASE = pathlib.Path(__file__).parent
OUT_DIR = BASE / "quality_reports"
NO_ANSWER = "нет ответа"

# Статистические критерии (ЭД, раздел 2.5): доля ответов с признаком за период.
# Предварительные пороги; базовые значения уточняются по контрольному набору
# вопросов (п. 7.4.5) и по первому кварталу эксплуатации.
CRITERIA = [
    # В демо-ответах 12.12.2026 признак был в 100 % ответов («статья 3» в тексте):
    # это повод для проверки, а не доказательство ошибки — порог после набора базы.
    ("freeform", "ссылки на статьи и пункты в обход меток [N]", None),
    ("document", "подмена документа (номер в тексте ≠ источник)", 0.05),
    ("level", "отнесение фрагмента не к тому уровню/категории", 0.05),
    ("reused", "один источник под разными уровнями", 0.05),
    ("coverage", "ответ без единой ссылки на источник", 0.10),
]


def load(path: pathlib.Path, since: str) -> list:
    return [r for r in quota.read_jsonl_tail(path, 10 ** 7) if r.get("ts", "") >= since]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--days", type=int, default=90)
    args = ap.parse_args()
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() - args.days * 86400))
    inter = load(quota.INTERACTIONS_LOG_PATH, since)
    events = load(quota.EVENTS_LOG_PATH, since)

    done = [r for r in inter if r.get("status") == "completed" and r.get("warnings")]
    n = len(done)
    lines = [f"# Отчёт о качестве ответов и функционировании за {args.days} дн. (с {since[:10]})", "",
             f"Сформирован {time.strftime('%Y-%m-%d %H:%M')}. Завершённых ответов с проверками: {n}.", ""]
    exceeded = []
    lines += ["## Признаки недостоверных ответов (п. 7.6.3)", "",
              "| Признак | Ответов | Доля | Порог | Статус |", "|---|---|---|---|---|"]
    for key, title, thr in CRITERIA:
        k = sum(1 for r in done if (r["warnings"].get(key) or 0))
        share = k / n if n else 0.0
        if thr is None:
            status = "база устанавливается"
        else:
            status = "—" if n < 20 else ("ПРЕВЫШЕН" if share > thr else "в норме")
        if status == "ПРЕВЫШЕН":
            exceeded.append(title)
        lines.append(f"| {title} | {k} | {share:.0%} | {'—' if thr is None else f'{thr:.0%}'} | {status} |")
    no_ans = sum(1 for r in done if NO_ANSWER in (r.get("answer") or "").lower())
    lines += [f"| ответ «нет ответа в документах» | {no_ans} | {no_ans / n:.0%} | — | для анализа тематик |" if n else
              "| ответ «нет ответа в документах» | 0 | — | — | — |", ""]
    if n < 20:
        lines += ["Ответов меньше 20 — доли статистически незначимы, статус не присваивается.", ""]

    durations = [r["duration_ms"] / 1000 for r in done if r.get("duration_ms")]
    kinds = {}
    for e in events:
        kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
    lines += ["## Показатели функционирования (п. 7.5.9)", ""]
    if durations:
        lines += [f"- Время ответа: медиана {statistics.median(durations):.0f} с, максимум {max(durations):.0f} с",]
    for ev, title in (("performance_threshold_exceeded", "превышений порога времени"),
                      ("context_window_saturated", "заполнений окна контекста"),
                      ("query_failed", "сбоев обработки"),
                      ("input_blocked", "заблокированных запросов (фильтр входа)"),
                      ("output_blocked", "заблокированных ответов (фильтр выхода)"),
                      ("retrieval_chunks_filtered", "исключений фрагментов при выдаче"),
                      ("query_blocked_rate_limit", "превышений квоты"),
                      ("account_locked", "блокировок учётных записей"),
                      ("integrity_check_failed", "нарушений целостности моделей"),
                      ("config_integrity_failed", "нарушений целостности конфигурации"),
                      ("index_integrity_failed", "нарушений целостности индекса")):
        lines.append(f"- {title}: {kinds.get(ev, 0)}")
    lines += ["", "## Вывод", ""]
    lines.append("Превышены критерии: " + "; ".join(exceeded) + ". Требуется анализ по разделу 2.6 ЭД."
                 if exceeded else "Критерии не превышены (или данных недостаточно).")
    OUT_DIR.mkdir(exist_ok=True)
    out = OUT_DIR / f"quality_{time.strftime('%Y%m%d')}_{args.days}d.md"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    quota.log_event("quality_report", "admin-console", days=args.days, answers=n, exceeded=exceeded)
    print("\n".join(lines))
    print(f"\nОтчёт: {out.relative_to(BASE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
