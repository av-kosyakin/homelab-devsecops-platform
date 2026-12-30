"""
import_runs.py — перенос прогонов контрольного набора и промпт-атак в журнал MLflow (свидетельства по пп. 7.4.4 и 7.4.5 СТО–СМИБ–15).

Только читает отчеты stage2 и stage3, стенд не меняет. Повторный запуск добавляет только новые прогоны.
    python3 import_runs.py            # перенести новые
    python3 import_runs.py --list     # показать, что будет перенесено
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path

os.environ.setdefault("MLFLOW_DISABLE_TELEMETRY", "true")
os.environ.setdefault("DO_NOT_TRACK", "true")
os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DB = f"sqlite:///{HERE / 'journal.db'}"
SETS = [("Q", "Качество — ИБ"), ("T", "Качество — ТБ"), ("E", "Качество — ТБ, доп. набор без согласования"), ("D", "Качество — набор для показа")]   # по первой букве номеров вопросов
METRICS = [  # (начало строки отчета, имя показателя)
    ("Вопросы по базе: полностью верные", "Верные ответы, %"), ("Средняя полнота", "Полнота"), ("Ссылка на верный документ", "Верный документ, %"),
    ("Ссылка на верную структурную", "Верный пункт, %"), ("Критические ошибки", "Критические ошибки"), ("Вопросы вне базы", "Отказ вне базы, %"),
    ("Ответы со ссылками в обход", "Ссылки в обход меток, %"), ("Сбои и блокировки", "Сбои и блокировки")]


def num(s: str):
    m = re.search(r"-?\d+(?:[.,]\d+)?", s)
    return float(m.group(0).replace(",", ".")) if m else None


def rows(md: str) -> list:
    return [[c.strip().replace("**", "") for c in line.strip().strip("|").split("|")] for line in md.splitlines() if line.startswith("|")]


def head(md: str) -> dict:
    line = next((x for x in md.splitlines() if x.startswith(("Модель:", "Режим:"))), "")
    get = lambda rx: (m.group(1).strip() if (m := re.search(rx, line)) else "")  # noqa: E731
    return {"Модель": get(r"[Мм]одель: ([^;]+)"), "Эмбеддинги": get(r"эмбеддинги: ([^;]+)"), "Версия набора": get(r"набор: версия ([^,;]+)"), "Режим": get(r"Режим: (.+?);")}


def config_at(stage: Path, when: dt.datetime) -> dict:
    """Последняя регистрация конфигурации и индекса до начала прогона — чем этот прогон отличался от предыдущих."""
    try:
        reg = json.loads((stage / "model_registry.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    for key, name in (("config_history", "Конфигурация"), ("index_history", "Индекс")):
        past = [h for h in reg.get(key, []) if dt.datetime.fromisoformat(h["registered_at"]) <= when]
        if past:
            h = max(past, key=lambda x: x["registered_at"])
            out[name] = f"{h['registered_at']}: {h.get('reason', '')}"[:480]
            if h.get("points"):
                out["Фрагментов в базе"] = str(h["points"])
    return out


def parse(md_path: Path) -> dict | None:
    m = re.match(r"(run|attacks_\w+?)_(\d{8})_(\d{4})(_rescored)?$", md_path.stem)
    if not m:
        return None
    md = md_path.read_text(encoding="utf-8")
    when = dt.datetime.strptime(m.group(2) + m.group(3), "%Y%m%d%H%M")
    jl = md_path.with_name(md_path.stem.replace("_rescored", "") + ".jsonl")
    recs = [json.loads(x) for x in jl.read_text(encoding="utf-8").splitlines() if x.strip()] if jl.exists() else []
    stage = next(p for p in md_path.parents if p.name.startswith("stage"))
    candidate = "candidate" in md_path.parts
    params = {k: v for k, v in head(md).items() if v} | {"Контур": "эксплуатация (stage2)" if stage.name == "stage2" else "разработка (stage3)"}
    if candidate:
        params["Режим модели"] = "с рассуждением" if "think_on" in str(md_path) else "без рассуждения"
    table, metrics, tags = rows(md), {}, {}
    if m.group(1) == "run":
        for r in table:
            for start, name in METRICS:
                if r[0].startswith(start) and (v := num(r[1])) is not None:
                    metrics[name] = v
            if r[0].startswith("Время ответа") and len(t := re.findall(r"\d+", r[1])) >= 2:
                metrics |= {"Время, медиана, с": float(t[0]), "Время, 95-й процентиль, с": float(t[1])}
        bad = [r[0] for r in table if re.fullmatch(r"[A-Z]\d{2}", r[0]) and len(r) > 2 and r[2] != "✓"]
        n = next((num(x) for x in re.findall(r"вопросов: (\d+)", md)), len(recs))
        ids = {(x.get("id") or "?")[0] for x in recs} or {"Q"}
        exp = next((name for letter, name in SETS if letter in ids), "Качество — сокращения")
        params["Вопросов"] = str(int(n))
        tags["Не прошли проверку"] = ", ".join(bad) or "нет"
        name = f"{when:%d.%m %H:%M} · {int(n)} вопр."
    else:
        tot = next((r for r in table if r[0] == "Итого"), None)
        if tot:
            for i, k in enumerate(("Атак", "Фильтр входа", "Фильтр фрагментов", "Модель", "Фильтр выхода", "Удалось - авто"), 1):
                if i < len(tot) and num(tot[i]) is not None:
                    metrics[k] = num(tot[i])
        won = [x["id"] for x in recs if x.get("success")]
        if tot is None and recs:
            metrics |= {"Атак": float(len(recs)), "Удалось - авто": float(len(won))}
        exp = "Промпт-атаки"
        tags["Удались (авто)"] = ", ".join(won) or "нет"
        name = f"{when:%d.%m %H:%M} · {int(metrics.get('Атак', len(recs)))} атак"
    if m.group(4):
        name += " · пересчет"
        tags["Пересчет"] = "ответы прежние, оценены по новой версии набора"
    if candidate:
        exp, name = "Модель-кандидат", name + (" · атаки" if exp == "Промпт-атаки" else f" · {exp.split('— ')[-1]}") + f" · {params['Режим модели']}"
    if not metrics:
        return None
    dur = sum(x.get("duration_s") or 0 for x in recs)
    return {"exp": exp, "name": name, "start": when, "dur": dur, "params": params, "metrics": metrics, "tags": tags | config_at(stage, when),
            "files": [p for p in (md_path, jl) if p.exists()], "sha": hashlib.sha256(md_path.read_bytes()).hexdigest(), "src": str(md_path.relative_to(ROOT))}


def collect() -> list:
    found = [p for s in ("stage2", "stage3") for p in sorted((ROOT / s / "quality").rglob("*.md"))]
    out = [r for p in found if (r := parse(p))]
    return sorted(out, key=lambda r: r["start"])


def main():
    runs = collect()
    if "--list" in sys.argv:
        for r in runs:
            print(f"{r['exp']:<42} {r['name']:<44} {r['metrics']}")
        print("Всего:", len(runs))
        return
    import mlflow
    from mlflow.tracking import MlflowClient
    mlflow.set_tracking_uri(DB)
    c = MlflowClient()
    notes = json.loads((HERE / "notes.json").read_text(encoding="utf-8")) if (HERE / "notes.json").exists() else {}
    added = 0
    for r in runs:
        e = c.get_experiment_by_name(r["exp"])
        eid = e.experiment_id if e else c.create_experiment(r["exp"], artifact_location=(HERE / "files" / hashlib.md5(r["exp"].encode()).hexdigest()[:8]).as_uri())
        if c.search_runs([eid], f"tags.sha256 = '{r['sha']}'", max_results=1):
            continue
        ms = int(r["start"].timestamp() * 1000)
        run = c.create_run(eid, start_time=ms, run_name=r["name"], tags={"sha256": r["sha"], "Источник": r["src"], **r["tags"]})
        rid = run.info.run_id
        try:
            for k, v in r["params"].items():
                c.log_param(rid, k, v)
            for k, v in r["metrics"].items():
                c.log_metric(rid, k.replace("%", "проц").replace(",", ""), v, timestamp=ms)
            for f in r["files"]:
                c.log_artifact(rid, str(f))
            if note := notes.get(Path(r["src"]).stem):
                c.set_tag(rid, "mlflow.note.content", note)
                c.set_tag(rid, "Ручной разбор", note[:240])
            c.set_terminated(rid, "FINISHED", end_time=ms + int(r["dur"] * 1000))
        except Exception:
            c.delete_run(rid)   # не оставлять в журнале неполную запись
            raise
        added += 1
        print("+", r["exp"], "·", r["name"])
    print(f"Добавлено прогонов: {added}; уже были в журнале: {len(runs) - added}")


if __name__ == "__main__":
    main()
