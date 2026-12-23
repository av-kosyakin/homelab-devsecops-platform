"""
Входной контроль документов для базы знаний (п. 7.2.1, 7.2.2, 7.2.9 СТО–СМИБ–15).

Документы кладутся в папку приема (по умолчанию ../_incoming_tb), а не сразу в docs/.
Проверки по каждому файлу:
  - формат: PDF или DOCX (23.12.2026); в DOCX — макросы, внедренные объекты, внешние ссылки,
    скрытый текст и непринятые исправления;
  - дубли: внутри папки и с уже принятыми документами (по SHA-256);
  - текстовый слой: среднее число символов на страницу (скан — OCR, точность ссылок ниже);
  - гриф и признаки внутренних документов на первых страницах («Для служебного пользования»,
    «ДСП», «секретно», «конфиденциально», план обеспечения ТБ, оценка уязвимости) — в базу
    допускаются только общедоступные документы;
  - скрытые инструкции и невидимые символы (тот же фильтр, что при индексации);
  - антивирус ClamAV (если установлен).
Итог по файлу: «принять», «проверить вручную» или «отклонить» — отчет intake/intake_<дата>.md.

    python3 intake_check.py                                   # проверить папку приема
    python3 intake_check.py --dir ПУТЬ                        # другая папка
    python3 intake_check.py --accept --approved-by andrey --source "передано подразделением ТБ, 22.12.2026"
        # скопировать файлы с итогом «принять» в docs/ТБ/ и внести в реестр (область ТБ)
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import content_filter as cf
import kb_register

BASE = Path(__file__).resolve().parent
DEFAULT_DIR = BASE.parent / "_incoming_tb"
OUT = BASE / "intake"
TARGET = kb_register.DOCS_DIR / "ТБ"
GRIF_RE = re.compile(r"(?i)для\s+служебного\s+пользования|(?<![А-Яа-яA-Za-z])ДСП(?![А-Яа-яA-Za-z])|"
                     r"(?<!не\s)секретно|конфиденциально|коммерческ\w+\s+тайн")
INTERNAL_RE = re.compile(r"(?i)план\w*\s+обеспечения\s+транспортной\s+безопасности\s+(?!.{0,40}(?:разрабатыва|утвержда|должен))|"
                         r"результат\w*\s+оценки\s+уязвимости|паспорт\w*\s+(?:объекта|безопасности)")
MIN_CHARS_PER_PAGE = 200
NPA_HEAD_RE = re.compile(r"(?i)\b(?:приказ|постановлени|федеральный закон|распоряжени)\w*\b|зарегистрировано в минюсте")


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return "sha256:" + h.hexdigest()


def pdf_pages(p: Path) -> list:
    from pypdf import PdfReader
    try:
        return [(pg.extract_text() or "") for pg in PdfReader(str(p)).pages]
    except Exception as e:  # битый или зашифрованный PDF
        raise RuntimeError(f"PDF не читается: {type(e).__name__}") from e


def clamav(paths: list) -> dict:
    exe = shutil.which("clamscan")
    if not exe or not paths:
        return {"engine": None, "infected": {}}
    r = subprocess.run([exe, "--no-summary", "--infected", *map(str, paths)], capture_output=True, text=True)
    infected = {}
    for line in r.stdout.splitlines():
        if line.endswith(" FOUND"):
            path, sig = line[:-6].rsplit(": ", 1)
            infected[path] = sig
    ver = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
    return {"engine": ver, "infected": infected}


def check(folder: Path) -> list:
    reg = kb_register.load()["documents"]
    known = {e["sha256"]: rel for rel, e in reg.items()}
    files = sorted(p for p in folder.rglob("*") if p.is_file() and not p.name.startswith("."))
    av = clamav([p for p in files if p.suffix.lower() in (".pdf", ".docx")])
    seen, out = {}, []
    for p in files:
        r = {"file": str(p.relative_to(folder)), "size": p.stat().st_size, "notes": [], "verdict": "принять"}
        if p.suffix.lower() not in (".pdf", ".docx"):
            r.update(verdict="отклонить", notes=["не PDF и не DOCX"]); out.append(r); continue
        r["sha256"] = h = sha256(p)
        if h in seen:
            r.update(verdict="отклонить", notes=[f"дубль файла {seen[h]}"]); out.append(r); continue
        seen[h] = r["file"]
        if h in known:
            r.update(verdict="отклонить", notes=[f"уже в базе: {known[h]}"]); out.append(r); continue
        if str(p) in av["infected"]:
            r.update(verdict="отклонить", notes=[f"ClamAV: {av['infected'][str(p)]}"]); out.append(r); continue
        is_docx = p.suffix.lower() == ".docx"
        try:
            if is_docx:
                import docx_text
                lines, dinfo = docx_text.paragraphs(p)
                body = [x for x in lines if x.strip() and not docx_text.SERVICE_LINE_RE.search(x)]
                pages = ["\n".join(body[i:i + 40]) for i in range(0, len(body), 40)] or [""]   # «страница» = 40 абзацев
                r["docx"] = dinfo
                if dinfo["macros"] or dinfo["embedded"] or dinfo["external_links"]:
                    r["verdict"] = "отклонить"
                    r["notes"].append(f"активное содержимое DOCX: макросы {dinfo['macros']}, вложения {len(dinfo['embedded'])}, внешние ссылки {dinfo['external_links']}")
                if dinfo["hidden_runs"] or dinfo["tracked_changes"] or dinfo["comments"]:
                    r["notes"].append(f"скрытый текст {dinfo['hidden_runs']}, исправления {dinfo['tracked_changes']}, примечания {dinfo['comments']}")
                    if r["verdict"] == "принять":
                        r["verdict"] = "проверить вручную"
                head = "\n".join(body[:15])          # шапка документа: гриф ставится в правом верхнем углу первой страницы
            else:
                pages = pdf_pages(p)
                head = "\n".join(pages[:2])
        except Exception as e:
            r.update(verdict="отклонить", notes=[f"файл не читается: {type(e).__name__}"]); out.append(r); continue
        text = "\n".join(pages)
        r["pages"] = len(pages)
        r["chars_per_page"] = cpp = round(len(text) / max(1, len(pages)))
        if GRIF_RE.search(head):
            r["verdict"] = "отклонить" if r["verdict"] != "отклонить" else r["verdict"]
            r["notes"].append("гриф или признак ограниченного доступа на первых страницах: «" + GRIF_RE.search(head).group(0) + "»")
        m = INTERNAL_RE.search(head)
        # нормативный акт о планах и оценке уязвимости (приказ, постановление) — не внутренний документ объекта
        if m and NPA_HEAD_RE.search(head):
            m = None
        if m and r["verdict"] != "отклонить":
            r["verdict"] = "проверить вручную"
            r["notes"].append("похоже на внутренний документ объекта: «" + m.group(0)[:60] + "»")
        if not is_docx and cpp < MIN_CHARS_PER_PAGE:
            r["notes"].append(f"мало текста ({cpp} симв./стр.) — вероятно, скан: нужен OCR")
            if r["verdict"] == "принять":
                r["verdict"] = "проверить вручную"
        flagged = [i + 1 for i, t in enumerate(pages) if cf.scan_chunk(t).blocked]
        if flagged:
            r["notes"].append(f"признаки скрытых инструкций или невидимых символов на стр. {flagged[:10]}")
            r["verdict"] = "отклонить"
        r["av"] = "OK" if av["engine"] else "не проверено (ClamAV не найден)"
        if not av["engine"] and r["verdict"] == "принять":
            r["notes"].append("антивирусная проверка не выполнена")
        out.append(r)
    return out, av["engine"]


def report(rows: list, engine, folder: Path) -> Path:
    OUT.mkdir(exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M")
    cnt = {v: sum(1 for r in rows if r["verdict"] == v) for v in ("принять", "проверить вручную", "отклонить")}
    lines = [f"# Входной контроль документов — {time.strftime('%Y-%m-%d %H:%M')}", "",
             f"Папка: {folder}; файлов: {len(rows)}; антивирус: {engine or 'не найден'}", "",
             f"Принять: {cnt['принять']} · проверить вручную: {cnt['проверить вручную']} · отклонить: {cnt['отклонить']}", "",
             "| Файл | Стр. | Симв./стр. | Итог | Замечания |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['file']} | {r.get('pages', '')} | {r.get('chars_per_page', '')} | {r['verdict']} | {'; '.join(r['notes'])} |")
    md = OUT / f"intake_{stamp}.md"
    md.write_text("\n".join(lines), encoding="utf-8")
    (OUT / f"intake_{stamp}.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n".join(lines[:6]))
    return md


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=str(DEFAULT_DIR))
    ap.add_argument("--accept", action="store_true")
    ap.add_argument("--approved-by", default="")
    ap.add_argument("--source", default="")
    args = ap.parse_args()
    folder = Path(args.dir).expanduser()
    if not folder.exists():
        print(f"Нет папки приема {folder}. Создайте ее и положите туда PDF.")
        return 1
    rows, engine = check(folder)
    md = report(rows, engine, folder)
    print(f"Отчет: {md.relative_to(BASE)}")
    if not args.accept:
        return 0
    if not (args.approved_by and args.source):
        print("Для --accept нужны --approved-by и --source.")
        return 1
    if not engine:
        print("Отказ: без антивирусной проверки документы не принимаются (п. 7.2.2).")
        return 1
    import quota
    reg = kb_register.load()
    n = 0
    for r in rows:
        if r["verdict"] != "принять":
            continue
        src = folder / r["file"]
        dst = TARGET / Path(r["file"]).name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        rel = str(dst.relative_to(kb_register.DOCS_DIR))
        e = kb_register._entry(dst, args.source, args.approved_by, kb_register.DEFAULT_LEGAL_BASIS, "ТБ")
        e["av_check"] = {"result": "OK", "engine": engine, "checked_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        reg["documents"][rel] = e
        quota.log_event("kb_document_approved", args.approved_by, document=rel, domain="ТБ", sha256=e["sha256"][:23])
        print(f"✓ {rel}")
        n += 1
    kb_register.save(reg)
    print(f"Принято в базу (область ТБ): {n}. Файлы «проверить вручную» вносятся после решения: python3 kb_register.py add ТБ/<файл> --domain ТБ ...")
    print("Дальше: python3 ingest.py — переиндексация; затем register_config.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
