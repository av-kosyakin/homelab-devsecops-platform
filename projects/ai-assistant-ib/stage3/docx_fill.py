"""
docx_fill.py — сборка DOCX по шаблону Word с метками. Только стандартная библиотека (новых компонентов нет).

Метки в шаблоне (оформление задает шаблон):
  {{поле}}            — подстановка текста; пустое значение → «требуется заполнить» с желтым выделением;
  {{?поле}}           — в начале абзаца: абзац остается, только если значение не пустое;
  {{*список}}         — абзац повторяется для каждого элемента списка строк;
  {{таблица.столбец}} — строка таблицы повторяется для каждой записи списка (пустой список — строка удаляется);
  {{>список.поле}}    — ячейка повторяется для каждой записи: столбцы таблицы (эксперты);
  {{^список*3+3}}     — ячейка шапки над повторяемыми столбцами: ее ширина в столбцах = 3 × число записей + 3;
  {{?поле}} в начале первой ячейки — вся таблица остается, только если значение не пустое.
Word может разбить метку на несколько фрагментов (run) — перед подстановкой они склеиваются.
"""
from __future__ import annotations

import io
import re
import zipfile
from xml.dom import minidom

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
TAG_RE = re.compile(r"\{\{\s*([?*>^]?)([^{}]+?)\s*\}\}")
BLANK = "требуется заполнить"
_BAD_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def _els(node, name):
    return list(node.getElementsByTagNameNS(W, name))


def _text(node) -> str:
    return "".join((t.firstChild.data if t.firstChild else "") for t in _els(node, "t"))


def _own_runs(par):
    return [r for r in _els(par, "r") if _closest(r, "p") is par]


def _closest(node, name):
    node = node.parentNode
    while node is not None and not (node.nodeType == node.ELEMENT_NODE and node.localName == name and node.namespaceURI == W):
        node = node.parentNode
    return node


def _run_text(run):
    return _text(run)


def _set_run(run, text, highlight=False):
    doc = run.ownerDocument
    for ch in list(run.childNodes):
        if not (ch.nodeType == ch.ELEMENT_NODE and ch.localName == "rPr"):
            run.removeChild(ch)
    if highlight:
        rpr = next((c for c in run.childNodes if c.nodeType == c.ELEMENT_NODE and c.localName == "rPr"), None)
        if rpr is None:
            rpr = doc.createElementNS(W, "w:rPr"); run.insertBefore(rpr, run.firstChild)
        h = doc.createElementNS(W, "w:highlight"); h.setAttributeNS(W, "w:val", "yellow")
        # порядок элементов в rPr задан схемой: highlight идет перед u, effect, vertAlign, lang и др.
        after = next((c for c in rpr.childNodes if c.nodeType == c.ELEMENT_NODE and c.localName in
                      ("u", "effect", "bdr", "shd", "fitText", "vertAlign", "rtl", "cs", "em", "lang", "eastAsianLayout", "specVanish", "oMath")), None)
        rpr.insertBefore(h, after)
    for i, line in enumerate(_BAD_XML.sub("", text).split("\n")):
        if i:
            run.appendChild(doc.createElementNS(W, "w:br"))
        t = doc.createElementNS(W, "w:t")
        t.setAttribute("xml:space", "preserve")
        t.appendChild(doc.createTextNode(line))
        run.appendChild(t)


def _fill_paragraph(par, get, missing):
    if "{{" not in _text(par):
        return
    runs = [r for r in _own_runs(par) if _els(r, "t")]
    full = "".join(_run_text(r) for r in runs)
    owner = []                                   # какому фрагменту принадлежит каждый символ
    for i, r in enumerate(runs):
        owner += [i] * len(_run_text(r))
    pieces, pos, touched = [], 0, set()
    for m in TAG_RE.finditer(full):
        touched |= set(owner[m.start():m.end()])
        pieces += _plain(full, pos, m.start(), owner)
        name = m.group(2)
        val = get(name)
        if m.group(1) == "?":
            pos = m.end(); continue
        if val is None or str(val).strip() == "":
            missing.add(name)
            pieces.append((owner[m.start()], BLANK, True))
        else:
            pieces.append((owner[m.start()], str(val), False))
        pos = m.end()
    pieces += _plain(full, pos, len(full), owner)
    # меняются только фрагменты с метками: остальные (номера страниц, табуляция) остаются как в шаблоне
    for i, text, hl in pieces:
        if i in touched:
            new = runs[i].cloneNode(True)
            _set_run(new, text, hl)
            runs[i].parentNode.insertBefore(new, runs[i])
    for i in touched:
        runs[i].parentNode.removeChild(runs[i])


def _plain(full, a, b, owner):
    out, i = [], a
    while i < b:
        j = i
        while j < b and owner[j] == owner[i]:
            j += 1
        out.append((owner[i], full[i:j], False)); i = j
    return out


def _tc_width(tc, value=None):
    w = _els(tc, "tcW")
    if value is not None and w:
        w[0].setAttributeNS(W, "w:w", str(value))
    return int(w[0].getAttributeNS(W, "w")) if w else 0


def _set_span(tc, n):
    pr = _els(tc, "tcPr")[0]
    for g in _els(pr, "gridSpan"):
        pr.removeChild(g)
    if n > 1:
        g = tc.ownerDocument.createElementNS(W, "w:gridSpan"); g.setAttributeNS(W, "w:val", str(n))
        w = _els(pr, "tcW")
        pr.insertBefore(g, w[0].nextSibling if w else pr.firstChild)   # по схеме — сразу после tcW


def _columns(tbl, data, missing):
    """Повтор столбцов: {{>список.поле}} и {{^список*a+b}}."""
    if not re.search(r"\{\{\s*>", _text(tbl)):
        return
    grid = _els(tbl, "tblGrid")[0]
    cols = [int(g.getAttributeNS(W, "w")) for g in _els(grid, "gridCol")]
    repeat = {}
    for tr in _els(tbl, "tr"):
        pos = 0
        for tc in _els(tr, "tc"):
            txt = _text(tc)
            span = _els(tc, "gridSpan")
            width = int(span[0].getAttributeNS(W, "val")) if span else 1
            m = TAG_RE.search(txt)
            if m and m.group(1) == "^":
                name, k, b = re.fullmatch(r"([^*+]+)(?:\*(\d+))?(?:\+(\d+))?", m.group(2)).groups()
                _set_span(tc, len(data[name]) * int(k or 1) + int(b or 0))
                for r in _els(tc, "r"):
                    _set_run(r, TAG_RE.sub("", _text(r)))
            elif m and m.group(1) == ">":
                name, field = m.group(2).split(".", 1)
                n = len(data[name])
                repeat[pos] = n
                for i, rec in enumerate(data[name]):
                    new = tc.cloneNode(True)
                    _tc_width(new, _share(cols[pos], n, i))
                    for p in _els(new, "p"):
                        _fill_paragraph(p, lambda _n, rec=rec, field=field: rec.get(field), missing)
                    tr.insertBefore(new, tc)
                tr.removeChild(tc)
            pos += width
    out = []
    for i, w in enumerate(cols):
        out += [_share(w, repeat[i], j) for j in range(repeat[i])] if i in repeat else [w]
    for g in _els(grid, "gridCol"):
        grid.removeChild(g)
    for w in out:
        g = grid.ownerDocument.createElementNS(W, "w:gridCol"); g.setAttributeNS(W, "w:w", str(w)); grid.appendChild(g)


def _share(width, n, i):
    return width * (i + 1) // n - width * i // n


def _process(root, data, missing):
    # 0. условные таблицы и повтор столбцов
    for tbl in _els(root, "tbl"):
        m = TAG_RE.match(_text(tbl))
        if m and m.group(1) == "?" and not data.get(m.group(2)):
            tbl.parentNode.removeChild(tbl); continue
        _columns(tbl, data, missing)
    # 1. строки таблиц
    for tr in _els(root, "tr"):
        names = [m.group(2) for m in TAG_RE.finditer(_text(tr))]
        tab = next((n.split(".")[0] for n in names if "." in n and isinstance(data.get(n.split(".")[0]), list)), None)
        if not tab:
            continue
        for rec in data[tab]:
            new = tr.cloneNode(True)
            tr.parentNode.insertBefore(new, tr)
            get = lambda n, rec=rec: rec.get(n.split(".", 1)[1]) if n.startswith(tab + ".") else data.get(n)  # noqa: E731
            for p in _els(new, "p"):
                _fill_paragraph(p, get, missing)
        tbl = tr.parentNode
        tbl.removeChild(tr)
        if not _els(tbl, "tr"):                  # таблица без строк недопустима
            tbl.parentNode.removeChild(tbl)
    # 2. абзацы: условие, список, поля
    for p in _els(root, "p"):
        if p.parentNode is None:
            continue
        m = TAG_RE.search(_text(p))
        if not m:
            continue
        kind, name = m.group(1), m.group(2)
        if kind == "?" and not data.get(name):
            p.parentNode.removeChild(p); continue
        if kind == "*":
            for item in data.get(name) or []:
                new = p.cloneNode(True); p.parentNode.insertBefore(new, p)
                _fill_paragraph(new, lambda n, item=item: item if n == name else data.get(n), missing)
            p.parentNode.removeChild(p); continue
        _fill_paragraph(p, data.get, missing)


def tags(template) -> set:
    """Все метки шаблона — для проверки, что код и шаблон согласованы."""
    out = set()
    with zipfile.ZipFile(template) as z:
        for n in z.namelist():
            if re.fullmatch(r"word/(document|header\d*|footer\d*)\.xml", n):
                for p in _els(minidom.parseString(z.read(n)), "p"):
                    out |= {m.group(2) for m in TAG_RE.finditer(_text(p))}
    return out


def fill(template, data: dict) -> tuple[bytes, list]:
    """(docx, незаполненные поля)."""
    missing, buf = set(), io.BytesIO()
    with zipfile.ZipFile(template) as z, zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as out:
        for info in z.infolist():
            raw = z.read(info.filename)
            if re.fullmatch(r"word/(document|header\d*|footer\d*)\.xml", info.filename):
                dom = minidom.parseString(raw)
                _process(dom.documentElement, data, missing)
                raw = dom.toxml(encoding="UTF-8")
            out.writestr(info.filename, raw)
    return buf.getvalue(), sorted(missing)
