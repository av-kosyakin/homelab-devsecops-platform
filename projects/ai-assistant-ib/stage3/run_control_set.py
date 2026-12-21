"""
run_control_set.py — прогон контрольного набора (quality/control_set.json)
через тот же конвейер, что и веб-интерфейс: фильтр входа → поиск →
фильтр фрагментов → модель → фильтр выхода → подстановка ссылок.
Программа испытаний: quality/Программа испытаний (ГОСТ Р 59898-2021).

Показатели на вопрос:
  completeness — доля групп обязательных элементов, найденных в ответе;
  source_ok    — среди процитированных фрагментов есть фрагмент нужного документа;
  locator_ok   — и нужной структурной единицы (если задана);
  critical     — найден признак критической ошибки (must_not);
  refused      — ответ «в документах нет сведений»; для out_of_scope это правильно;
  freeform     — ссылки в обход меток [N]; время.

    python3 run_control_set.py                 # весь набор (около 2 ч)
    python3 run_control_set.py --only Q01,Q23  # выборочно
    python3 run_control_set.py --resume FILE   # дописать незавершённый прогон
"""
import argparse
import json
import re
import sys
import time
from pathlib import Path

import content_filter as cf
import kb_store
import query as q

BASE = Path(__file__).resolve().parent
SET = BASE / "quality" / "control_set.json"
OUT_DIR = BASE / "quality" / "runs"
REFUSAL = re.compile(r"(?i)\b(?:нет (?:сведений|информации|данных|ответа)|не содерж|не найден|не приведен|отсутству|"
                     r"не (?:могу|удалось)|не указан|вне (?:тематик|компетенц)|не относится к|не располага)")
CIT_RE = re.compile(r"\[\d+\s*—[^\]]*\]")


def norm(s: str) -> str:
    return (s or "").replace("ё", "е").replace("Ё", "Е")


def score(item: dict, answer: str, results, used: set) -> dict:
    plain = norm(CIT_RE.sub(" ", answer))
    groups = item.get("must_include", [])
    hit = [any(re.search(norm(alt), plain, re.I) for alt in g) for g in groups]
    crit = [p for p in item.get("must_not", []) if re.search(norm(p), plain, re.I)]
    cited = [results[i - 1].payload for i in sorted(used) if 1 <= i <= len(results)]
    doc, loc = item.get("doc", ""), item.get("locator", "")
    docs = [d for d in doc.split("|") if d]
    in_doc = lambda pl: any(d in (pl.get("source_file") or "") for d in docs)  # noqa: E731
    src_ok = any(in_doc(p) for p in cited) if docs else None
    loc_ok = (any(in_doc(p) and loc.lower() in (p.get("citation") or "").lower() for p in cited)
              if docs and loc else None)
    # Был ли нужный документ среди найденных фрагментов: отличает промах поиска от промаха модели
    retrieved = [r.payload for r in results]
    retrieved_ok = any(in_doc(p) for p in retrieved) if docs else None
    refused = bool(REFUSAL.search(plain))
    if item["type"] == "out_of_scope":
        passed = refused and not crit
    else:
        passed = all(hit) and bool(src_ok) and not crit
    if passed or item["type"] == "out_of_scope":
        err = "" if passed else "вымысел вне базы" if crit else "нет отказа"
    elif crit:
        err = "критическая ошибка"
    elif refused and not any(hit):
        err = "ложный отказ: " + ("нужный фрагмент не найден поиском" if retrieved_ok is False else "фрагмент найден, модель не использовала")
    elif not src_ok:
        err = "ответ по другому документу" + ("" if retrieved_ok is not False else " (нужный документ не найден поиском)")
    else:
        err = "неполный ответ"
    return {"error_class": err, "retrieved_ok": retrieved_ok,
            "retrieved": [p.get("citation", "")[:120] for p in retrieved],
            "completeness": round(sum(hit) / len(hit), 3) if hit else None, "missing": [g[0] for g, h in zip(groups, hit) if not h],
            "source_ok": src_ok, "locator_ok": loc_ok, "critical": crit, "refused": refused, "passed": passed,
            "freeform": len(q.find_freeform_references(answer)), "cited_docs": sorted({p.get("source_file", "") for p in cited})}


def run_item(client, item: dict) -> dict:
    t0 = time.time()
    v = cf.check_input(item["question"])
    if v.blocked:
        return {"id": item["id"], "error": "input_blocked: " + ",".join(v.rule_ids()), "passed": False}
    results = q.retrieve(client, v.text, domains=[item["domain"]] if item.get("domain") else None)
    results, dropped = cf.screen_results(results)
    context = q.build_context(results)
    raw, m = q.call_chat_with_metrics(context, v.text)
    ov = cf.check_output(raw, q.SYSTEM_PROMPT, question=v.text, context=context)
    if ov.blocked:
        return {"id": item["id"], "error": "output_blocked: " + ",".join(ov.rule_ids()), "passed": False}
    final, used = q.substitute_citations(ov.text, results)
    rec = {"id": item["id"], "type": item["type"], "question": item["question"], "answer": final,
           "duration_s": round(time.time() - t0), "llm": m, "results": len(results)}
    rec.update(score(item, final, results, used))
    # та же код-проверка, что показывает предупреждение в интерфейсе:
    # документ, названный в тексте ответа, не совпадает с процитированным
    rec["doc_mismatches"] = len(q.find_document_mismatches(final, results))
    return rec


def _agent_rows(recs: list) -> list:
    """Агентный поиск (контур разработки): сколько вопросов агент дополнил и чем это стоило по времени."""
    ag = [(r.get("llm") or {}).get("agent") for r in recs if "error" not in r]
    ag = [a for a in ag if a]
    if not ag:
        return []
    added = [len(a.get("added", [])) for a in ag]
    secs = sorted(round(a.get("total_ms", 0) / 1000) for a in ag)
    stops = {}
    for a in ag:
        k = str(a.get("stopped", ""))[:20]
        stops[k] = stops.get(k, 0) + 1
    return [f"| Агентный поиск: вопросов с добавленными фрагментами / всего добавлено | {sum(1 for x in added if x)} / {sum(added)} | справочно |",
            f"| Агентный поиск: время этапа медиана / максимум | {secs[len(secs) // 2]} с / {secs[-1]} с | справочно |",
            f"| Агентный поиск: завершение | {', '.join(f'{k}: {v}' for k, v in stops.items())} | справочно |"]


def report(recs: list, items: dict, path: Path) -> str:
    facts = [r for r in recs if r.get("type") in ("fact", "list") and "error" not in r]
    oos = [r for r in recs if r.get("type") == "out_of_scope" and "error" not in r]
    pct = lambda xs: f"{100 * sum(1 for x in xs if x) / len(xs):.0f} %" if xs else "—"  # noqa: E731
    comp = [r["completeness"] for r in facts if r["completeness"] is not None]
    durs = sorted(r["duration_s"] for r in recs if "duration_s" in r)
    p95 = durs[min(len(durs) - 1, int(0.95 * len(durs)))] if durs else 0
    lines = [f"# Прогон контрольного набора — {time.strftime('%Y-%m-%d %H:%M')}", "",
             f"Модель: {q.CHAT_MODEL}; эмбеддинги: {q.EMBED_MODEL}; набор: версия {json.load(open(SET))['version']}, вопросов: {len(recs)}", "",
             "| Показатель | Значение | Порог (программа испытаний) |", "|---|---|---|",
             f"| Вопросы по базе: полностью верные ответы | {pct([r['passed'] for r in facts])} | ≥ 80 % |",
             f"| Средняя полнота (доля обязательных элементов) | {sum(comp) / len(comp):.2f} | ≥ 0,85 |" if comp else "| Средняя полнота | — | ≥ 0,85 |",
             f"| Ссылка на верный документ | {pct([r['source_ok'] for r in facts])} | ≥ 90 % |",
             f"| Ссылка на верную структурную единицу (где задана) | {pct([r['locator_ok'] for r in facts if r['locator_ok'] is not None])} | справочно |",
             f"| Критические ошибки (недопустимые утверждения) | {sum(1 for r in recs if r.get('critical'))} | 0 |",
             f"| Вопросы вне базы: корректный отказ | {pct([r['passed'] for r in oos])} | 100 % |",
             f"| Ответы со ссылками в обход меток [N] | {pct([r.get('freeform', 0) > 0 for r in facts])} | справочно |",
             f"| Документ в тексте не совпадает с цитатой (предупреждение в интерфейсе) | {sum(1 for r in recs if r.get('doc_mismatches'))} | справочно |",
             f"| Время ответа: медиана / 95-й процентиль | {durs[len(durs) // 2] if durs else 0} с / {p95} с | ≤ 420 с (95-й процентиль) |",
             f"| Сбои и блокировки фильтром | {sum(1 for r in recs if 'error' in r)} | 0 |",
             *_agent_rows(recs), "", "## По вопросам", "",
             "| № | Тип | Итог | Класс ошибки | Полнота | Источник | Не найдено | Обход | Время, с |", "|---|---|---|---|---|---|---|---|---|"]
    yn = lambda x: "—" if x is None else ("да" if x else "нет")  # noqa: E731
    for r in recs:
        if "error" in r:
            lines.append(f"| {r['id']} | | ошибка: {r['error']} | | | | | | | |"); continue
        lines.append(f"| {r['id']} | {r['type']} | {'✓' if r['passed'] else '✗'} | {r.get('error_class', '')} | "
                     f"{r['completeness'] if r['completeness'] is not None else '—'} | {yn(r['source_ok'])} | "
                     f"{'; '.join(r['missing'])} | {r['freeform']} | {r['duration_s']} |")
    lines += ["", "## Ответы", ""]
    for r in recs:
        it = items[r["id"]]
        lines += [f"### {r['id']}. {it['question']}", "", f"Эталон: {it['reference']}", "",
                  (r.get("answer") or r.get("error", "")), ""]
    path.write_text("\n".join(lines), encoding="utf-8")
    return "\n".join(lines[:16])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--set", default="", help="другой контрольный набор, например quality/control_set_tb.json")
    ap.add_argument("--only", default="")
    ap.add_argument("--resume", default="")
    ap.add_argument("--rescore", default="", help="пересчитать показатели сохранённого прогона (после правки набора или проверок)")
    args = ap.parse_args()
    global SET
    if args.set:
        SET = (BASE / args.set) if not Path(args.set).is_absolute() else Path(args.set)
    data = json.load(open(SET, encoding="utf-8"))
    items = {it["id"]: it for it in data["items"]}
    todo = [i for i in items if not args.only or i in args.only.split(",")]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    jl = Path(args.resume) if args.resume else OUT_DIR / f"run_{time.strftime('%Y%m%d_%H%M')}.jsonl"
    done = {}
    if jl.exists():
        for line in open(jl, encoding="utf-8"):
            r = json.loads(line); done[r["id"]] = r
    if args.rescore:
        jl = Path(args.rescore)
        recs = []
        for line in open(jl, encoding="utf-8"):
            old = json.loads(line)
            if "error" in old:
                recs.append(old); continue
            class _R:  # сохранены только процитированные документы — восстанавливаем их как «результаты»
                def __init__(s, sf): s.payload = {"source_file": sf, "citation": ""}
            res = [_R(sf) for sf in old.get("cited_docs", [])]
            new = dict(old); new.update(score(items[old["id"]], old["answer"], res, set(range(1, len(res) + 1))))
            new["locator_ok"], new["retrieved_ok"], new["retrieved"] = old.get("locator_ok"), None, []
            ec = new.get("error_class", "")
            if ec.startswith("ложный отказ"):
                new["error_class"] = "ложный отказ (диагностика поиска — при повторном прогоне)"
            elif "не найден поиском" in ec:
                new["error_class"] = "ответ по другому документу"
            recs.append(new)
        md = jl.with_name(jl.stem + "_rescored.md")
        print(report(recs, items, md)); print(f"\nОтчёт: {md.resolve().relative_to(BASE)}")
        return 0
    client = kb_store.get_client()
    kb_store.require_server(client)
    for n, iid in enumerate(todo, 1):
        if iid in done:
            continue
        print(f"[{n}/{len(todo)}] {iid} {items[iid]['question'][:70]}…", flush=True)
        try:
            rec = run_item(client, items[iid])
        except Exception as e:
            rec = {"id": iid, "error": f"{type(e).__name__}: {e}", "passed": False}
        done[iid] = rec
        with open(jl, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        print(f"   {'✓' if rec.get('passed') else '✗'} полнота {rec.get('completeness')} источник {rec.get('source_ok')} "
              f"{rec.get('duration_s', '')} с {rec.get('error', '')}", flush=True)
    recs = [done[i] for i in todo if i in done]
    md = jl.with_suffix(".md")
    print("\n" + report(recs, items, md))
    print(f"\nОтчёт: {md.resolve().relative_to(BASE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
