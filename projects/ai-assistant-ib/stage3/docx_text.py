"""
Извлечение текста из DOCX для базы знаний (23.12.2026: нормативная база ТБ передана в DOCX — выгрузка СПС).

Без сторонних библиотек: документ читается как ZIP с XML (word/document.xml). Абзацы — по порядку,
таблицы — построчно («ячейка | ячейка»), чтобы строки перечней и критериев не склеивались.
Удаляются служебные строки СПС («Документ предоставлен КонсультантПлюс … Дата сохранения»).
Нумерация пунктов в выгрузках СПС — текстом, не автонумерацией Word: номера пунктов сохраняются.
Скрытый текст (w:vanish) не извлекается и отмечается в сведениях о файле.
"""
import re
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
SERVICE_LINE_RE = re.compile(r"(?i)документ предоставлен\s*консультантплюс|www\.consultant\.ru|^\s*дата сохранения:")


def _para_text(p) -> tuple:
    out, hidden = [], 0
    for r in p.iter(W + "r"):
        rpr = r.find(W + "rPr")
        if rpr is not None and rpr.find(W + "vanish") is not None:
            hidden += 1
            continue
        for e in r:
            if e.tag == W + "t":
                out.append(e.text or "")
            elif e.tag == W + "tab":
                out.append("\t")
            elif e.tag in (W + "br", W + "cr"):
                out.append("\n")
    return "".join(out), hidden


def paragraphs(path) -> tuple:
    """(список строк документа по порядку, сведения: скрытые фрагменты, исправления, макросы, внешние ссылки, вложения)."""
    z = zipfile.ZipFile(str(path))
    names = z.namelist()
    root = ET.fromstring(z.read("word/document.xml"))
    body = root.find(W + "body")
    lines, hidden = [], 0
    for el in list(body):
        if el.tag == W + "p":
            t, h = _para_text(el)
            hidden += h
            lines.append(t)
        elif el.tag == W + "tbl":
            for tr in el.iter(W + "tr"):
                cells = []
                for tc in tr.findall(W + "tc"):
                    parts = []
                    for p in tc.iter(W + "p"):
                        t, h = _para_text(p)
                        hidden += h
                        if t.strip():
                            parts.append(t.strip())
                    cells.append(" ".join(parts))
                if any(cells):
                    lines.append(" | ".join(cells))
            lines.append("")
    raw = z.read("word/document.xml").decode("utf-8", "ignore")
    rels = z.read("word/_rels/document.xml.rels").decode("utf-8", "ignore") if "word/_rels/document.xml.rels" in names else ""
    info = {
        "hidden_runs": hidden,
        "tracked_changes": len(re.findall(r"<w:(?:ins|del) ", raw)),
        "comments": "word/comments.xml" in names,
        "macros": any("vbaproject" in n.lower() for n in names),
        "external_links": len(re.findall(r'TargetMode="External"', rels)),
        "embedded": [n for n in names if n.startswith("word/embeddings/")],
    }
    return lines, info


def extract_text(path) -> str:
    lines, _ = paragraphs(path)
    kept = [ln for ln in lines if not SERVICE_LINE_RE.search(ln)]
    return "\n".join(kept)


if __name__ == "__main__":
    import sys
    for a in sys.argv[1:]:
        t = extract_text(Path(a))
        print(f"== {a}: {len(t)} симв.\n{t[:1500]}\n")
