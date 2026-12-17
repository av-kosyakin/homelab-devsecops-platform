"""
Извлечение таблиц "мера защиты x уровень/класс" из приложений нормативных
документов ФСТЭК (приказы N17, N21 и их "Состав и содержание мер...")
средствами pdfplumber (по структуре ячеек таблицы), а не текстовым
regex-разбором. Текстовый разбор (chunking.py) на такой таблице теряет
информацию о пустых ячейках: если у меры нет "+" для какого-то уровня,
из извлечённого текста пропадает сам символ, а не только "+", и понять
по голым пробелам, какому столбцу соответствует оставшийся "+", нельзя
надёжно — а это документ, определяющий обязательные меры защиты, поэтому
гадать здесь недопустимо. pdfplumber читает реальную сетку ячеек PDF и
отдаёт пустую ячейку как '', в правильной позиции.
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

import pdfplumber

MEASURE_CODE_RE = re.compile(r"^[А-ЯЁ]{2,4}\.\d{1,2}$")

# Фраза встречается один раз в начале таблицы (на последующих страницах
# таблица продолжается без повтора шапки со столбцами).
HEADER_HINTS = ("Уровни защищенности", "Уровень доверия", "Классы защищенности")

MIN_ROWS_FOR_TABLE = 5


@dataclass
class MeasureTable:
    doc_title: str
    source_file: str
    column_labels: List[str]  # напр. ["4", "3", "2", "1"]
    column_kind: str  # "уровень защищенности" / "уровень доверия" и т.п.
    rows: List[Tuple[str, str, List[bool]]]  # (код, описание, применимость по столбцам)


def _kind_phrase(hint: str) -> str:
    return {
        "Уровни защищенности": "уровень защищенности",
        "Уровень доверия": "уровень доверия",
        "Классы защищенности": "класс защищенности",
    }.get(hint, hint.lower())


def extract_measure_tables(pdf_path: str, doc_title: str, source_file: str) -> List[MeasureTable]:
    rows: List[Tuple[str, str, List[bool]]] = []
    labels: Optional[List[str]] = None
    kind: Optional[str] = None
    in_table = False

    try:
        with pdfplumber.open(pdf_path) as pdf:
            for page in pdf.pages:
                text = page.extract_text() or ""
                hint = next((h for h in HEADER_HINTS if h in text), None)

                for table in page.extract_tables():
                    for row in table:
                        if not row:
                            continue
                        cells = [(c or "").strip() for c in row]

                        if labels is None:
                            non_empty = [c for c in cells if c]
                            looks_like_labels = (
                                hint is not None
                                and 2 <= len(non_empty) <= 10
                                and all(len(c) <= 4 for c in non_empty)
                                and all(not MEASURE_CODE_RE.match(c) for c in non_empty)
                            )
                            if looks_like_labels:
                                labels = non_empty
                                kind = _kind_phrase(hint)
                                in_table = True
                                continue

                        if not in_table or labels is None:
                            continue

                        code = cells[0]
                        if not MEASURE_CODE_RE.match(code):
                            continue  # заголовок раздела (римские цифры) и т.п.

                        n = len(labels)
                        if len(cells) < n + 1:
                            continue
                        marks = cells[-n:]
                        desc = " ".join(c for c in cells[1:-n] if c).strip()
                        applies = [bool(m) for m in marks]
                        rows.append((code, desc, applies))
    except Exception:
        return []

    if len(rows) < MIN_ROWS_FOR_TABLE or labels is None or kind is None:
        return []

    return [
        MeasureTable(
            doc_title=doc_title,
            source_file=source_file,
            column_labels=labels,
            column_kind=kind,
            rows=rows,
        )
    ]


def build_chunk_dicts_from_table(table: MeasureTable) -> List[dict]:
    """
    Возвращает список словарей {label, text} — без зависимости от класса
    Chunk из chunking.py, чтобы модуль можно было протестировать отдельно.
    ingest.py оборачивает их в Chunk(...) сам.
    """
    chunks: List[dict] = []

    for code, desc, applies in table.rows:
        applicable = [lbl for lbl, ok in zip(table.column_labels, applies) if ok]
        if applicable:
            scope = f"Применяется для: {table.column_kind} {', '.join(applicable)}."
        else:
            scope = "Не отмечена как применимая ни для одного значения в этой таблице."
        text = f"{code} {desc}\n{scope}"
        chunks.append({
            "label": f"Приложение, мера {code}",
            "text": text,
        })

    for col_idx, label in enumerate(table.column_labels):
        applicable_rows = [(code, desc) for code, desc, applies in table.rows if applies[col_idx]]
        if not applicable_rows:
            continue
        lines = [f"{code} — {desc}" for code, desc in applicable_rows]
        body = "\n".join(lines)
        text = (
            f"Полный перечень мер защиты, применяемых для значения "
            f"«{table.column_kind} {label}» (всего {len(applicable_rows)} мер из {len(table.rows)}):\n{body}"
        )
        chunks.append({
            "label": f"Приложение, сводный перечень мер для {table.column_kind} {label}",
            "text": text,
        })

    return chunks
