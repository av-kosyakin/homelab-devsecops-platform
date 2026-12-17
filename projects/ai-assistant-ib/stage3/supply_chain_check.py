"""
supply_chain_check.py — проверка цепочки поставки компонентов системы ИИ
(пакет C Этапа 8; пп. 7.3.3, 7.3.4, 7.3.7, 7.5.7, 7.2.2, 7.7.4 СТО–СМИБ–15).

Шаги (каждый пропускается с пояснением, если нужного инструмента нет):
  1. lock      — фиксация установленных версий Python-зависимостей с хешами
                 (requirements.lock; установка: pip install --require-hashes -r requirements.lock)
  2. pip-audit — известные уязвимости Python-зависимостей (PyPI / OSV)
  3. trivy     — уязвимости образа Qdrant и Go-зависимостей бинарника Ollama
  4. osv       — уязвимости самой Ollama по её версии (база OSV)
  5. bdu       — поиск компонентов в выгрузке БДУ ФСТЭК России (vullist.xlsx)
  6. clamav    — антивирусная проверка документов базы знаний; результат
                 записывается в реестр документов (kb_documents.json, поле av_check)
Отчёты — в supply_chain/<дата>/, сводка — summary.md, событие в журнале.

Подготовка (один раз):
  brew install trivy clamav
  (настройка ClamAV — см. вывод шага clamav при первом запуске)
  python3 -m venv .venv-tools
  .venv-tools/bin/pip install pip-tools pip-audit cyclonedx-bom openpyxl

Запуск:  python3 supply_chain_check.py            # все шаги
         python3 supply_chain_check.py --only clamav,bdu
"""
from __future__ import annotations

import argparse
import getpass
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

import requests

import kb_register
import quota

BASE = pathlib.Path(__file__).parent
TOOLS = BASE / ".venv-tools" / "bin"
QDRANT_IMAGE = "qdrant/qdrant:v1.20.0"
OLLAMA_BIN = "/opt/homebrew/opt/ollama/bin/ollama"
BDU_URL = "https://bdu.fstec.ru/files/documents/vullist.xlsx"


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def tool(name):
    p = TOOLS / name
    return str(p) if p.exists() else shutil.which(name)


# ---------- 1. lock ----------
def step_lock(out: pathlib.Path) -> dict:
    compile_ = tool("pip-compile")
    if not compile_:
        return {"status": "skipped", "note": "нет pip-tools (.venv-tools/bin/pip install pip-tools)"}
    frozen = run([sys.executable, "-m", "pip", "freeze", "--exclude-editable"]).stdout
    src = BASE / "requirements.frozen.txt"
    src.write_text(frozen, encoding="utf-8")
    r = run([compile_, "--quiet", "--generate-hashes", "--allow-unsafe", "--strip-extras",
             "--output-file", str(BASE / "requirements.lock"), str(src)])
    if r.returncode != 0:
        return {"status": "error", "note": r.stderr[-800:]}
    lock = (BASE / "requirements.lock").read_text(encoding="utf-8")
    pins = len(re.findall(r"^[A-Za-z0-9_.\-]+==", lock, re.M))
    hashes = lock.count("--hash=sha256:")
    return {"status": "ok", "packages": pins, "hashes": hashes,
            "note": "установленные версии зафиксированы с хешами в requirements.lock"}


# ---------- 2. pip-audit ----------
def step_pip_audit(out: pathlib.Path) -> dict:
    pa = tool("pip-audit")
    if not pa:
        return {"status": "skipped", "note": "нет pip-audit (.venv-tools/bin/pip install pip-audit)"}
    if not (BASE / "requirements.lock").exists():
        return {"status": "skipped", "note": "сначала шаг lock"}
    report = out / "pip_audit.json"
    run([pa, "--disable-pip", "--no-deps", "-r", str(BASE / "requirements.lock"),
         "--format", "json", "--output", str(report)])
    if not report.exists():
        return {"status": "error", "note": "pip-audit не создал отчёт"}
    data = json.loads(report.read_text(encoding="utf-8"))
    deps = data.get("dependencies", data if isinstance(data, list) else [])
    vulns = [(d["name"], d["version"], v["id"], ", ".join(v.get("fix_versions", [])))
             for d in deps for v in d.get("vulns", [])]
    return {"status": "ok", "packages": len(deps), "vulns": len(vulns),
            "details": [f"{n} {ver}: {vid} (исправлено в {fix or '—'})" for n, ver, vid, fix in vulns]}


# ---------- 3. trivy ----------
def _trivy_count(path: pathlib.Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    sev = {}
    details = []
    for res in data.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            sev[v.get("Severity", "UNKNOWN")] = sev.get(v.get("Severity", "UNKNOWN"), 0) + 1
            if v.get("Severity") in ("CRITICAL", "HIGH"):
                details.append(f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('VulnerabilityID')} "
                               f"({v.get('Severity')}, исправлено в {v.get('FixedVersion') or '—'})")
    return sev, details


def step_trivy(out: pathlib.Path) -> dict:
    tv = shutil.which("trivy")
    if not tv:
        return {"status": "skipped", "note": "нет trivy (brew install trivy)"}
    res = {"status": "ok"}
    img = out / "trivy_qdrant_image.json"
    run([tv, "image", "--quiet", "--format", "json", "--output", str(img), QDRANT_IMAGE])
    if img.exists():
        res["qdrant_image"], res["qdrant_high"] = _trivy_count(img)
    if pathlib.Path(OLLAMA_BIN).exists():
        ob = out / "trivy_ollama_binary.json"
        run([tv, "rootfs", "--quiet", "--format", "json", "--output", str(ob),
             str(pathlib.Path(OLLAMA_BIN).resolve().parent)])
        if ob.exists():
            res["ollama_binary"], res["ollama_high"] = _trivy_count(ob)
    d = run(["docker", "image", "inspect", QDRANT_IMAGE, "--format", "{{index .RepoDigests 0}}"])
    res["qdrant_digest"] = d.stdout.strip() or None
    return res


# ---------- 4. osv: сама Ollama ----------
def step_osv(out: pathlib.Path) -> dict:
    v = run(["ollama", "--version"]).stdout
    m = re.search(r"(\d+\.\d+\.\d+)", v)
    if not m:
        return {"status": "skipped", "note": "не удалось определить версию Ollama"}
    ver = m.group(1)
    try:
        r = requests.post("https://api.osv.dev/v1/query", timeout=30, json={
            "version": ver, "package": {"name": "github.com/ollama/ollama", "ecosystem": "Go"}})
        r.raise_for_status()
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "ollama_version": ver, "note": f"OSV недоступен: {e}"}
    vulns = r.json().get("vulns", [])
    (out / "osv_ollama.json").write_text(json.dumps(r.json(), ensure_ascii=False, indent=2), encoding="utf-8")

    def fixed_in(v):
        return [e["fixed"] for a in v.get("affected", []) for rg in a.get("ranges", [])
                for e in rg.get("events", []) if "fixed" in e]

    def cves(v):
        return ",".join(a for a in v.get("aliases", []) if a.startswith("CVE")) or v["id"]
    no_fix = [v for v in vulns if not fixed_in(v)]
    # В базе Go для Ollama у части записей не указана исправленная версия —
    # OSV тогда сопоставляет их с ЛЮБОЙ версией. Такие записи — не доказанная
    # уязвимость текущей версии, а кандидаты на ручной разбор (NVD, БДУ, GitHub).
    return {"status": "ok", "ollama_version": ver, "vulns": len(vulns),
            "without_fixed_version": len(no_fix),
            "details": [f"{cves(x)} ({x['id']}): {x.get('summary', '')[:100]}"
                        + ("" if fixed_in(x) else " — исправленная версия в OSV не указана, разобрать вручную")
                        for x in vulns]}


# ---------- 5. БДУ ФСТЭК ----------
# Продукт в БДУ (как в поле «Название ПО» и в скобках поля «Версия ПО») → как
# узнать нашу версию. Сопоставление идёт по версии, помеченной именно этим
# продуктом: в одной записи БДУ перечисляются и версии ОС-сборок (РЕД ОС,
# Astra, Debian), и простой поиск по числу давал ложные «затрагивает».
def _our_versions() -> dict:
    v = {}
    m = re.search(r"(\d+\.\d+\.\d+)", run(["ollama", "--version"]).stdout)
    v["Ollama"] = m.group(1) if m else None
    v["Qdrant"] = QDRANT_IMAGE.split(":v")[-1]
    m = re.search(r"Docker Desktop (\d+\.\d+\.\d+)", run(["docker", "version", "--format",
                                                         "{{.Server.Platform.Name}}"]).stdout)
    v["Docker Desktop"] = m.group(1) if m else None
    for prod, dist in (("PyPDF", "pypdf"), ("Streamlit", "streamlit"), ("pdfplumber", "pdfplumber"),
                       ("Requests", "requests"), ("bcrypt", "bcrypt"), ("qdrant-client", "qdrant-client")):
        try:
            import importlib.metadata as md
            v[prod] = md.version(dist)
        except Exception:  # noqa: BLE001
            v[prod] = None
    v["llama.cpp"] = None  # встроен в Ollama, своей версии у сборки нет
    return v


BDU_SCRIPT = r"""
import json, re, sys, openpyxl
ours = json.loads(sys.argv[2])
def vt(x): return tuple(int(p) for p in re.findall(r"\d+", x)[:4])
def verdict(field, prod, our):
    if not our: return "версия не определена — разобрать вручную"
    o = vt(our); found = False
    for m in re.finditer(r"(?:(от)\s+([\d.]+)\s+)?(до\s+)?([\d.]+)(\s+включительно)?\s*\(" + re.escape(prod) + r"\)", field, re.I):
        found = True
        lo, upto, hi, incl = m.group(2), m.group(3), m.group(4), m.group(5)
        if upto or lo:
            if (not lo or o >= vt(lo)) and (o <= vt(hi) if incl else o < vt(hi)): return "ЗАТРАГИВАЕТ"
        elif o == vt(hi): return "ЗАТРАГИВАЕТ"
    return "не затрагивает текущую версию" if found else "версия продукта не указана — разобрать вручную"
wb = openpyxl.load_workbook(sys.argv[1], read_only=True)
it = wb.worksheets[0].iter_rows(values_only=True)
for r in it:
    if r and r[0] == "Идентификатор": h = {k: i for i, k in reversed(list(enumerate(r)))}; break
res = []
for r in it:
    names = [n.strip() for n in str(r[h["Название ПО"]] or "").split(",")]
    for prod, our in ours.items():
        if any(n.lower() == prod.lower() for n in names):
            res.append({"bdu": r[0], "product": prod, "our_version": our,
                        "verdict": verdict(str(r[h["Версия ПО"]] or ""), prod, our),
                        "severity": str(r[h["Уровень опасности уязвимости"]] or "").split(" (")[0],
                        "fix": str(r[h["Информация об устранении"]] or ""),
                        "cve": ",".join(re.findall(r"CVE-\d{4}-\d+", str(r[h["Идентификаторы других систем описаний уязвимости"]] or ""))),
                        "title": str(r[h["Наименование уязвимости"]] or "")[:160]})
print(json.dumps(res, ensure_ascii=False))
"""


def step_bdu(out: pathlib.Path) -> dict:
    xlsx = BASE / "supply_chain" / "vullist.xlsx"
    if not xlsx.exists():
        try:
            r = requests.get(BDU_URL, timeout=120)
            r.raise_for_status()
            xlsx.write_bytes(r.content)
        except Exception as e:  # noqa: BLE001
            return {"status": "manual", "note": (
                f"выгрузку БДУ скачать не удалось ({type(e).__name__}). Сайт ФСТЭК использует сертификат "
                f"НУЦ Минцифры — откройте {BDU_URL} в Яндекс Браузере и сохраните файл как "
                f"{xlsx.relative_to(BASE)}, затем повторите: python3 supply_chain_check.py --only bdu")}
    py = TOOLS / "python"
    if not py.exists():
        return {"status": "skipped", "note": "нет .venv-tools с openpyxl"}
    ours = _our_versions()
    r = run([str(py), "-c", BDU_SCRIPT, str(xlsx), json.dumps(ours)])
    if r.returncode != 0:
        return {"status": "error", "note": r.stderr[-500:]}
    res = json.loads(r.stdout)
    (out / "bdu_triage.json").write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    hit = [x for x in res if x["verdict"] == "ЗАТРАГИВАЕТ"]
    manual = [x for x in res if "вручную" in x["verdict"]]
    by_prod = {}
    for x in res:
        by_prod.setdefault(x["product"], 0)
        by_prod[x["product"]] += 1
    return {"status": "ok", "bdu_date": time.strftime("%Y-%m-%d", time.localtime(xlsx.stat().st_mtime)),
            "our_versions": {k: v for k, v in ours.items() if v}, "records_by_product": by_prod,
            "affecting": len(hit), "manual_review": len(manual),
            "details": [f"{x['bdu']} {x['product']} {x['our_version']}: {x['verdict']} — {x['severity']}; "
                        f"{x['fix']}; {x['cve']}" for x in hit + manual]}


# ---------- 6. ClamAV ----------
def step_clamav(out: pathlib.Path) -> dict:
    scan = shutil.which("clamscan")
    if not scan:
        return {"status": "skipped", "note": "нет ClamAV (brew install clamav)"}
    upd = run(["freshclam", "--quiet"]) if shutil.which("freshclam") else None
    if upd is not None and upd.returncode not in (0, 1):
        return {"status": "error", "note": (
            "freshclam не обновил базы. Первая настройка:\n"
            "  cp /opt/homebrew/etc/clamav/freshclam.conf.sample /opt/homebrew/etc/clamav/freshclam.conf\n"
            "  sed -i '' 's/^Example/#Example/' /opt/homebrew/etc/clamav/freshclam.conf\n"
            "  freshclam\n" + upd.stderr[-300:])}
    engine = run([scan, "--version"]).stdout.strip()
    # В именах части документов есть переводы строк, а clamscan выводит по
    # строке на файл — поэтому сканируем жёсткие ссылки с безопасными именами
    # и сопоставляем результат обратно (сами файлы не копируются и не меняются).
    tmp = BASE / "supply_chain" / "_avscan"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    mapping = {}
    for i, f in enumerate(sorted(p for p in kb_register.DOCS_DIR.rglob("*") if p.is_file())):
        link = tmp / f"{i:04d}{f.suffix}"
        try:
            link.hardlink_to(f)
        except OSError:
            shutil.copy2(f, link)
        mapping[link.name] = f
    r = run([scan, "-r", "--no-summary", str(tmp)])
    if r.returncode not in (0, 1):
        shutil.rmtree(tmp, ignore_errors=True)
        return {"status": "error", "note": r.stderr[-500:]}
    (out / "clamscan.txt").write_text(r.stdout, encoding="utf-8")
    results = {}
    for line in r.stdout.splitlines():
        m = re.match(r"(.+): (OK|.+ FOUND)$", line)
        if m and pathlib.Path(m.group(1)).name in mapping:
            results[str(mapping[pathlib.Path(m.group(1)).name].resolve())] = m.group(2)
    shutil.rmtree(tmp, ignore_errors=True)
    extra = [f"{f.relative_to(kb_register.DOCS_DIR)}: {v}" for f_str, v in results.items()
             for f in [pathlib.Path(f_str)] if v != "OK"]
    reg = kb_register.load()
    infected, checked = [], 0
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    for rel, e in reg["documents"].items():
        verdict = results.get(str((kb_register.DOCS_DIR / rel).resolve()))
        if verdict is None:
            continue
        checked += 1
        e["av_check"] = {"result": verdict, "engine": engine, "checked_at": stamp}
        if verdict != "OK":
            infected.append(f"{rel}: {verdict}")
    kb_register.save(reg)
    # заражённые файлы вне реестра (например, подброшенные в docs/) тоже показываем
    infected = sorted(set(infected) | set(extra))
    return {"status": "ok", "engine": engine, "files_scanned": len(results),
            "registered_checked": checked, "infected": len(infected), "details": infected}


STEPS = {"lock": step_lock, "pip-audit": step_pip_audit, "trivy": step_trivy,
         "osv": step_osv, "bdu": step_bdu, "clamav": step_clamav}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="шаги через запятую: " + ", ".join(STEPS))
    args = ap.parse_args()
    names = args.only.split(",") if args.only else list(STEPS)
    out = BASE / "supply_chain" / time.strftime("%Y%m%d_%H%M")
    out.mkdir(parents=True, exist_ok=True)
    summary = {}
    for n in names:
        print(f"── {n} …", flush=True)
        try:
            summary[n] = STEPS[n](out)
        except Exception as e:  # noqa: BLE001
            summary[n] = {"status": "error", "note": f"{type(e).__name__}: {e}"}
        s = summary[n]
        print(f"   {s['status']}: " + json.dumps({k: v for k, v in s.items() if k not in ("status", "details")},
                                                 ensure_ascii=False))
        for d in s.get("details", [])[:15]:
            print(f"     • {d}")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    md = [f"# Проверка цепочки поставки {out.name}\n"]
    for n, s in summary.items():
        md.append(f"## {n}: {s['status']}\n")
        md += [f"- {k}: {v}" for k, v in s.items() if k not in ("status", "details")]
        md += [f"  - {d}" for d in s.get("details", [])]
        md.append("")
    (out / "summary.md").write_text("\n".join(md), encoding="utf-8")
    quota.log_event("supply_chain_check", getpass.getuser(), report=str(out.relative_to(BASE)),
                    result={n: s["status"] for n, s in summary.items()})
    print(f"\nОтчёт: {out.relative_to(BASE)}/summary.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
