"""
kb_register.py — реестр документов базы знаний (пп. 7.2.1, 7.2.4, 7.2.9
СТО–СМИБ–15): для каждого документа фиксируются источник, дата получения,
правовое основание использования, выполненные преобразования, контрольная
сумма и работник, принявший решение о включении. ingest.py индексирует
только документы из реестра с совпадающей контрольной суммой.

    python3 kb_register.py init --approved-by andrey --source "официальные сайты ..."
    python3 kb_register.py add "Приказы ФСТЭК /новый.pdf" --approved-by andrey --source "fstec.ru, 2026-12-20"
    python3 kb_register.py check
    python3 kb_register.py list
"""
from __future__ import annotations

import argparse
import getpass
import json
import pathlib
import sys
import time

import integrity
import quota

BASE_DIR = pathlib.Path(__file__).parent
DOCS_DIR = BASE_DIR / "docs"
REGISTER_PATH = BASE_DIR / "kb_documents.json"
DEFAULT_LEGAL_BASIS = "официально опубликованный документ, находящийся в открытом доступе"
PURPOSE = "нормативная база ИБ — соответствует назначению системы ИИ"
# Область знаний документа (21.12.2026: база транспортной безопасности). Документы в docs/ТБ/ — «ТБ», остальные — «ИБ».
DOMAINS = ("ИБ", "ТБ")
PURPOSES = {"ИБ": PURPOSE, "ТБ": "нормативная база транспортной безопасности — соответствует назначению системы ИИ"}


def _doc_files():
    """Документы базы знаний: PDF и DOCX (23.12.2026)."""
    return [p for p in DOCS_DIR.rglob("*") if p.suffix.lower() in (".pdf", ".docx") and not p.name.startswith("~$")]


def domain_of(rel_path: str, entry: dict | None = None) -> str:
    if entry and entry.get("domain") in DOMAINS:
        return entry["domain"]
    return "ТБ" if rel_path.replace("\\", "/").split("/")[0] == "ТБ" else "ИБ"


def load() -> dict:
    if REGISTER_PATH.exists():
        return json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
    return {"documents": {}}


def save(reg: dict) -> None:
    REGISTER_PATH.write_text(json.dumps(reg, ensure_ascii=False, indent=2), encoding="utf-8")


def _entry(path: pathlib.Path, source: str, approved_by: str, legal_basis: str, domain: str = "ИБ") -> dict:
    ocr = path.with_suffix(".ocr.txt")
    return {
        "domain": domain,
        "sha256": integrity.hash_file(path),
        "size": path.stat().st_size,
        "source": source,
        "obtained_at": time.strftime("%Y-%m-%d", time.localtime(path.stat().st_mtime)),
        "legal_basis": legal_basis,
        "transformations": ("OCR (" + ocr.name + ")" if ocr.exists() else
                            "извлечение текста DOCX: абзацы, таблицы построчно, служебные строки СПС удалены"
                            if path.suffix.lower() == ".docx" else "извлечение текстового слоя PDF"),
        "purpose_check": PURPOSES.get(domain, PURPOSE),
        "approved_by": approved_by,
        "approved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "av_check": None,  # заполняется антивирусной проверкой (пакет C)
    }


def status(rel_path: str, path: pathlib.Path, reg: dict | None = None) -> str:
    """approved | unregistered | changed"""
    reg = reg or load()
    e = reg["documents"].get(rel_path)
    if e is None:
        return "unregistered"
    return "approved" if e["sha256"] == integrity.hash_file(path) else "changed"


def check() -> dict:
    reg = load()
    present = {str(p.relative_to(DOCS_DIR)): p for p in sorted(_doc_files())}
    res = {"unregistered": [], "changed": [], "missing": [], "approved": 0}
    for rel, p in present.items():
        s = status(rel, p, reg)
        if s == "approved":
            res["approved"] += 1
        else:
            res[s].append(rel)
    res["missing"] = [rel for rel in reg["documents"] if rel not in present]
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="внести в реестр все ещё не учтённые документы docs/")
    a = sub.add_parser("add", help="внести (или перевнести после обновления) один документ")
    a.add_argument("path", help="путь относительно docs/")
    for p in (i, a):
        p.add_argument("--approved-by", required=True, help="кто принял решение о включении")
        p.add_argument("--source", required=True, help="источник получения")
        p.add_argument("--legal-basis", default=DEFAULT_LEGAL_BASIS)
        p.add_argument("--domain", choices=DOMAINS, default=None, help="область знаний; по умолчанию — по папке (docs/ТБ/ → ТБ)")
    sub.add_parser("check")
    sub.add_parser("list")
    args = ap.parse_args()
    who = getpass.getuser()

    if args.cmd in ("init", "add"):
        reg = load()
        targets = ([DOCS_DIR / args.path] if args.cmd == "add"
                   else [p for p in sorted(_doc_files())
                         if str(p.relative_to(DOCS_DIR)) not in reg["documents"]])
        for p in targets:
            if not p.exists():
                print(f"✗ нет файла {p}")
                return 1
            rel = str(p.relative_to(DOCS_DIR))
            reg["documents"][rel] = _entry(p, args.source, args.approved_by, args.legal_basis,
                                           args.domain or domain_of(rel))
            quota.log_event("kb_document_approved", who, document=rel, approved_by=args.approved_by,
                            sha256=reg["documents"][rel]["sha256"][:23])
            print(f"✓ {rel}")
        save(reg)
        print(f"Внесено: {len(targets)}. Всего в реестре: {len(reg['documents'])}.")
        return 0

    if args.cmd == "list":
        for rel, e in sorted(load()["documents"].items()):
            print(f"  {e['approved_at'][:10]}  {e['approved_by']:<10} {domain_of(rel, e)}  {rel}")
        return 0

    res = check()
    print(f"В реестре и не изменены: {res['approved']}")
    for k, title in (("unregistered", "не внесены в реестр"), ("changed", "изменены после внесения"),
                     ("missing", "в реестре, но файла нет")):
        for rel in res[k]:
            print(f"  🚫 {title}: {rel}")
    return 0 if not (res["unregistered"] or res["changed"]) else 1


if __name__ == "__main__":
    sys.exit(main())
