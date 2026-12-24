"""
Разбиение текста документа на чанки с привязкой к реальной структуре
документа (статья / пункт / раздел), а не к произвольному числу
символов.

Это прямой ответ на главную находку Этапа 1 (см. test_results.md):
qwen3:8b систематически путает номер статьи, даже когда реальный текст
подставлен в контекст. Если номер статьи/пункта зафиксирован в
метаданных чанка на этапе индексации (где его определяет код, а не
модель), то при ответе эту метку можно подставить программно —
модели вообще не нужно "вспоминать" число.

Документы в этой коллекции бывают трёх видов, и для каждого используется
свой уровень парсинга, по убыванию точности:

1. Федеральные законы (152-ФЗ, 187-ФЗ) — чёткая структура "Статья N.".
2. Приказы ФСТЭК/ФСБ, ГОСТы — обычно нумерованные пункты вида "4.1",
   "5.2.3" или "Пункт N".
3. Всё остальное (документы без распознанной структуры) — запасной
   вариант: чанки по абзацам с перекрытием, с меткой только "документ,
   часть N" — это честно хуже, чем точная ссылка на статью, но лучше,
   чем вообще никакой структуры.
"""

import re
from dataclasses import dataclass
from typing import List


@dataclass
class Chunk:
    doc_title: str          # например "152-ФЗ" или имя файла без расширения
    source_file: str        # исходное имя файла
    label: str               # то, что покажем как ссылку: "Статья 3" / "п. 4.2" / "фрагмент 3"
    heading: str              # заголовок статьи/пункта, если есть ("Основные понятия")
    text: str
    chapter: str = ""         # "Глава 2", если применимо

    def citation(self) -> str:
        parts = [self.doc_title]
        if self.chapter:
            parts.append(self.chapter)
        parts.append(self.label)
        return ", ".join(parts)


STATYA_RE = re.compile(
    r"(?m)^\s*Статья\s+(\d+(?:\.\d+)?)\.?\s*([^\n]*)"
)
GLAVA_RE = re.compile(
    r"(?m)^\s*Глава\s+(\d+)\.?\s*([^\n]*)"
)
# Пункты вида "4.1" или "4.1.2" в начале строки — типичная нумерация в
# приказах ФСТЭК и ГОСТах.
#
# Исправлено 15.12.2026 по результатам испытаний (контрольный набор, Q15/Q16/Q19):
# 1) однородный номер («61») считается пунктом только с точкой («61.») —
#    иначе подстрочные сноски вида «24 Подпункт «а» пункта 5 ...» в приказе
#    ФСТЭК № 117 разрывали п. 61 и давали фрагментам ложные метки «п. 20–27»;
# 2) многоуровневый номер («2.1.1») допускает термин со строчной буквы и
#    двоеточием («2.1.1 защита информации; ЗИ: Деятельность...») — так в ГОСТ
#    оформлены термины, и каждое определение становится отдельным фрагментом.
NUMBERED_CLAUSE_RE = re.compile(
    r"(?m)^\s*(?:(\d{1,2}(?:\.\d{1,2}){1,3})\.?\s+(?=[А-ЯA-Z(]|[а-яё][^\n:]{0,150}:)"
    r"|(\d{1,2})\.\s+(?=[А-ЯA-Z(]))"
)
# Заголовок приложения ("Приложение" / "Приложение к ...") — в приказах
# ФСТЭК (17/21/235/239 и т.п.) за ним обычно идёт таблица базового
# набора мер защиты, но коды мер в ней (ИАФ.1, УПД.2, ЗНИ.8 и т.д.) не
# совпадают с форматом NUMBERED_CLAUSE_RE, поэтому без отдельной
# обработки вся таблица "слипается" с последним распознанным пунктом
# основного текста — и получает неверную, вводящую в заблуждение метку.
APPENDIX_MARKER_RE = re.compile(r"(?m)^\s*Приложение\b")
MEASURE_CODE_RE = re.compile(
    r"(?m)^\s*([А-ЯЁ]{2,4}\.\d{1,2})\s+(?=[А-ЯЁ(])"
)

# Нумерованное определение внутри статьи вида "7) объекты ... ;" —
# та же идея, что и у APPENDIX_MARKER_RE/MEASURE_CODE_RE выше: статья
# "Основные понятия" сваливает сразу несколько терминов в один чанк,
# и редкий термин (например, подпункт 7 из восьми) проигрывает по
# векторной похожести короткому, однофокусному пункту другого документа,
# который буквально повторяет искомую фразу. Подтверждено диагностикой
# (diag_rank5.py, декабрь 2026): целый чанк "Статья 2" 187-ФЗ попадает
# только на 20-22 место в выдаче на вопрос "что такое объект КИИ",
# тогда как короткие пункты приказа №239 — в топ-2.
DEFINITION_ITEM_RE = re.compile(r"(?m)^\s*(\d{1,2})\)\s+(?=[а-яёА-ЯЁ])")
# В актах с изменениями есть пункты «1.1)», «7.2)» (16-ФЗ, ст. 1): без этого определение зоны ТБ попадало в «подпункт 1»
# и ссылка была неточной (24.12.2026). Только для DOCX (база ТБ): разбивка документов ИБ проверена и не меняется.
DEFINITION_ITEM_SUB_RE = re.compile(r"(?m)^\s*(\d{1,2}(?:\.\d{1,2})?)\)\s+(?=[а-яёА-ЯЁ])")
MIN_DEFINITION_ITEMS = 3

MIN_CHUNK_CHARS = 40          # слишком короткие "огрызки" между заголовками пропускаем
MAX_FALLBACK_CHUNK_CHARS = 1500
FALLBACK_OVERLAP_CHARS = 200


def _split_by_statya(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    matches = list(STATYA_RE.finditer(text))
    if not matches:
        return []

    # Параллельно найдём главы, чтобы знать, в какой главе находится статья.
    glavas = list(GLAVA_RE.finditer(text))

    def chapter_for_position(pos: int) -> str:
        current = ""
        for g in glavas:
            if g.start() <= pos:
                num, title = g.group(1), g.group(2).strip()
                current = f"Глава {num}" + (f" «{title}»" if title else "")
            else:
                break
        return current

    chunks: List[Chunk] = []
    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        if len(body) < MIN_CHUNK_CHARS:
            continue
        article_num = m.group(1)
        heading = m.group(2).strip().strip('"«»').rstrip(".")
        chunks.append(
            Chunk(
                doc_title=doc_title,
                source_file=source_file,
                label=f"Статья {article_num}",
                heading=heading,
                text=body,
                chapter=chapter_for_position(start),
            )
        )
    return chunks


# Заголовок части документа для выгрузки СПС в DOCX (23.12.2026, база ТБ). Наименование приложения там разбито на
# несколько строк прописными буквами, а между ним и пунктом 1 стоят служебная таблица «Список изменяющих документов»
# и заголовок «I. Общие положения»: бралась последняя строка, и ссылка выходила обрывочной («ТРАНСПОРТА (В ЧАСТИ ...»).
_EDITORIAL_RE = re.compile(r"(?i)^\|?[\s|]*список изменяющих документов|^\(?(?:в ред\.|введен)|^\|")
_ROMAN_HEAD_RE = re.compile(r"^[IVXLС]+\.\s")
MAX_SECTION_HEADING = 110


def _is_caps(line: str) -> bool:
    letters = [c for c in line if c.isalpha()]
    return len(letters) >= 5 and sum(c.isupper() for c in letters) / len(letters) > 0.9


def _annex_heading(text: str, start: int) -> str:
    """Наименование приложения над пунктом: строки прописными подряд, без служебных строк."""
    lines = [x.strip() for x in text[max(0, start - 2500):start].splitlines() if x.strip()]
    i = len(lines) - 1
    while i >= 0 and i >= len(lines) - 12 and not _is_caps(lines[i]):
        i -= 1
    if i < 0 or not _is_caps(lines[i]):
        return ""
    title = []
    while i >= 0 and _is_caps(lines[i]):
        title.insert(0, lines[i])
        i -= 1
    out = re.sub(r"\s+", " ", " ".join(title))
    out = out.capitalize()
    for w in ("Российской Федерации", "Правительства"):
        out = re.sub(w, w, out, flags=re.IGNORECASE)
    if len(out) > MAX_SECTION_HEADING:
        out = out[:MAX_SECTION_HEADING].rsplit(" ", 1)[0].rstrip(" ,(") + "…"
    return out


def _split_by_numbered_clauses(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    matches = list(NUMBERED_CLAUSE_RE.finditer(text))
    # Нужно хотя бы несколько совпадений, иначе это, скорее всего, случайные
    # цифры в тексте, а не настоящая нумерация пунктов.
    if len(matches) < 5:
        return []

    chunks: List[Chunk] = []
    section = 0
    section_heading = ""
    prev_major = None
    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        clause_num = m.group(1) or m.group(2)
        try:
            major = int(clause_num.split(".")[0])
        except ValueError:
            major = None

        # Некоторые документы внутри ОДНОГО файла содержат две независимо
        # пронумерованные части (классический случай — постановления
        # Правительства: сам текст постановления, "1. Утвердить...,
        # 2. Признать утратившим силу...", и приложенные к нему Требования,
        # которые начинают СВОЮ нумерацию заново с "1. Настоящий документ
        # устанавливает..."). Подтверждено на ПП №1119 (декабрь 2026):
        # без этой проверки обе части получали одинаковые метки "п. 1" и
        # "п. 2" — ссылка становилась неоднозначной (неясно, к какому из
        # двух разных текстов она относится). Если номер пункта вдруг
        # "скатился назад" — считаем, что началась новая пронумерованная
        # часть документа, и используем текст прямо перед новым "1." как
        # заголовок раздела (обычно это что-то вроде "ТРЕБОВАНИЯ к защите
        # персональных данных...").
        if prev_major is not None and major is not None and major < prev_major:
            section += 1
            preceding = text[max(0, start - 300):start].strip()
            candidate = preceding.splitlines()[-1].strip() if preceding else ""
            section_heading = candidate if candidate and len(candidate) <= 120 else f"раздел {section + 1} документа"
            if source_file.lower().endswith(".docx"):
                bad = _EDITORIAL_RE.search(candidate) or _ROMAN_HEAD_RE.search(candidate) or candidate.endswith(":") \
                    or _is_caps(candidate) or candidate[:1].islower() or candidate.startswith("(")
                section_heading = _annex_heading(text, start) or (f"раздел {section + 1} документа" if bad else section_heading)

        if len(body) < MIN_CHUNK_CHARS:
            prev_major = major if major is not None else prev_major
            continue

        chunks.append(
            Chunk(
                doc_title=doc_title,
                source_file=source_file,
                label=f"п. {clause_num}",
                heading="",
                text=body,
                chapter=section_heading if section > 0 else "",
            )
        )
        prev_major = major if major is not None else prev_major
    return chunks


def _split_fallback(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    chunks: List[Chunk] = []
    pos = 0
    idx = 0
    n = len(text)
    while pos < n:
        end = min(pos + MAX_FALLBACK_CHUNK_CHARS, n)
        # стараемся не резать посреди слова/абзаца — подвинем конец к
        # ближайшему переносу строки назад, если он не слишком далеко
        if end < n:
            nl = text.rfind("\n", pos, end)
            if nl != -1 and nl > pos + MAX_FALLBACK_CHUNK_CHARS // 2:
                end = nl
        body = text[pos:end].strip()
        if len(body) >= MIN_CHUNK_CHARS:
            idx += 1
            chunks.append(
                Chunk(
                    doc_title=doc_title,
                    source_file=source_file,
                    label=f"фрагмент {idx} (без распознанной нумерации — точность ссылки ниже)",
                    heading="",
                    text=body,
                )
            )
        if end >= n:
            break
        pos = max(end - FALLBACK_OVERLAP_CHARS, pos + 1)
    return chunks


def _split_definitions_from_chunk(chunk: Chunk) -> List[Chunk]:
    """Если статья — это пронумерованный список определений ("1) ...;
    2) ...; ... N) ...;"), режем её на отдельные чанки по одному термину,
    ДОПОЛНИТЕЛЬНО сохраняя один сводный чанк со всей статьёй целиком (как
    и для таблицы мер в _split_appendix_from_chunk) — на случай вопросов
    про статью в целом, а не про конкретный термин."""
    item_re = DEFINITION_ITEM_SUB_RE if chunk.source_file.lower().endswith(".docx") else DEFINITION_ITEM_RE
    matches = list(item_re.finditer(chunk.text))
    if len(matches) < MIN_DEFINITION_ITEMS:
        return [chunk]

    # «все понятия» — только для статьи с определениями; в DOCX прочие перечни помечаются «целиком»
    # (в PDF метка прежняя: на нее опирается подбор сводных фрагментов в query.py).
    is_terms = not chunk.source_file.lower().endswith(".docx") or "понятия" in (chunk.heading or "").lower()
    result: List[Chunk] = [
        Chunk(
            doc_title=chunk.doc_title,
            source_file=chunk.source_file,
            label=f"{chunk.label} ({'все понятия целиком' if is_terms else 'целиком'})",
            heading=chunk.heading,
            text=chunk.text,
            chapter=chunk.chapter,
        )
    ]
    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(chunk.text)
        body = chunk.text[start:end].strip()
        if len(body) < MIN_CHUNK_CHARS:
            continue
        item_num = m.group(1)
        result.append(
            Chunk(
                doc_title=chunk.doc_title,
                source_file=chunk.source_file,
                label=f"{chunk.label}, подпункт {item_num}",
                heading=chunk.heading,
                text=body,
                chapter=chunk.chapter,
            )
        )
    return result


def _split_appendix_from_chunk(chunk: Chunk) -> List[Chunk]:
    """Если внутри чанка затесалось приложение с таблицей мер защиты
    (см. комментарий к APPENDIX_MARKER_RE) — выделяем его в отдельные
    чанки по каждому коду меры, вместо того чтобы оставлять всё под
    неверной меткой исходного (предшествующего) пункта."""
    m = APPENDIX_MARKER_RE.search(chunk.text)
    if not m:
        return [chunk]

    before = chunk.text[:m.start()].strip()
    appendix_text = chunk.text[m.start():]

    result: List[Chunk] = []
    if len(before) >= MIN_CHUNK_CHARS:
        result.append(
            Chunk(
                doc_title=chunk.doc_title,
                source_file=chunk.source_file,
                label=chunk.label,
                heading=chunk.heading,
                text=before,
                chapter=chunk.chapter,
            )
        )

    measure_matches = list(MEASURE_CODE_RE.finditer(appendix_text))
    if len(measure_matches) < 5:
        # Не похоже на таблицу мер (коды не распознаны) — не выдумываем
        # структуру, но хотя бы честно помечаем как "Приложение", а не
        # оставляем под неверным номером предыдущего пункта.
        tail = appendix_text.strip()
        if len(tail) >= MIN_CHUNK_CHARS:
            result.append(
                Chunk(
                    doc_title=chunk.doc_title,
                    source_file=chunk.source_file,
                    label="Приложение (без распознанной нумерации — точность ссылки ниже)",
                    heading=chunk.heading,
                    text=tail,
                    chapter=chunk.chapter,
                )
            )
        return result or [chunk]

    # Помимо точных чанков по каждой мере (ниже) добавляем ЕЩЁ ОДИН,
    # сводный чанк со всей таблицей целиком. Проверено диагностикой:
    # для широких вопросов вида "какие меры предписаны для уровня N"
    # отдельные чанки по одной мере (короткие, узкие по смыслу) почти
    # не попадают в топ выдачи — ни одна из 108 мер приказа №21 не
    # вошла даже в топ-80. Сводный чанк с более длinным связным текстом
    # нужен специально для таких вопросов; для точной ссылки на
    # конкретную меру по-прежнему используются чанки ниже.
    overview_text = appendix_text.strip()
    if len(overview_text) >= MIN_CHUNK_CHARS:
        result.append(
            Chunk(
                doc_title=chunk.doc_title,
                source_file=chunk.source_file,
                label="Приложение (сводная таблица мер — для общего перечня по уровню, не для точной ссылки на одну меру)",
                heading="",
                text=overview_text,
                chapter=chunk.chapter,
            )
        )

    for i, mm in enumerate(measure_matches):
        start = mm.start()
        end = measure_matches[i + 1].start() if i + 1 < len(measure_matches) else len(appendix_text)
        body = appendix_text[start:end].strip()
        if len(body) < MIN_CHUNK_CHARS:
            continue
        code = mm.group(1)
        result.append(
            Chunk(
                doc_title=chunk.doc_title,
                source_file=chunk.source_file,
                label=f"Приложение, мера {code}",
                heading="",
                text=body,
                chapter=chunk.chapter,
            )
        )
    return result


MAX_EMBED_CHUNK_CHARS = 6000
EMBED_CHUNK_OVERLAP_CHARS = 150


def _split_long_text(text: str, max_chars: int, overlap: int) -> List[str]:
    if len(text) <= max_chars:
        return [text]
    parts: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        end = min(pos + max_chars, n)
        if end < n:
            nl = text.rfind("\n", pos, end)
            if nl != -1 and nl > pos + max_chars // 2:
                end = nl
        part = text[pos:end].strip()
        if part:
            parts.append(part)
        if end >= n:
            break
        pos = max(end - overlap, pos + 1)
    return parts


def _cap_chunk_size(chunk: Chunk) -> List[Chunk]:
    # Ollama/bge-m3 падает с "the input length exceeds the context length"
    # даже на обычном русском юридическом тексте в 10-27 тыс. символов
    # (не только на экстремально длинных кусках) — слишком большой чанк
    # (например, статья/пункт со множеством подпунктов) режем на части,
    # сохраняя метку с пометкой "часть N/M", чтобы не терять контент.
    pieces = _split_long_text(chunk.text, MAX_EMBED_CHUNK_CHARS, EMBED_CHUNK_OVERLAP_CHARS)
    if len(pieces) <= 1:
        return [chunk]
    total = len(pieces)
    return [
        Chunk(
            doc_title=chunk.doc_title,
            source_file=chunk.source_file,
            label=f"{chunk.label} (часть {i}/{total})",
            heading=chunk.heading,
            text=piece,
            chapter=chunk.chapter,
        )
        for i, piece in enumerate(pieces, start=1)
    ]


def chunk_document(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    """
    Пытается разобрать документ по убывающей точности:
    Статья → нумерованный пункт → запасной вариант по символам.
    Возвращает список Chunk с метаданными, которые заполнил код,
    а не модель. Дополнительно режет слишком длинные чанки, чтобы не
    упираться в лимит контекста модели эмбеддингов.
    """
    chunks = _split_by_statya(text, doc_title, source_file)
    if not chunks:
        chunks = _split_by_numbered_clauses(text, doc_title, source_file)
    if not chunks:
        chunks = _split_fallback(text, doc_title, source_file)

    expanded: List[Chunk] = []
    for c in chunks:
        expanded.extend(_split_appendix_from_chunk(c))

    with_definitions: List[Chunk] = []
    for c in expanded:
        with_definitions.extend(_split_definitions_from_chunk(c))

    capped: List[Chunk] = []
    for c in with_definitions:
        capped.extend(_cap_chunk_size(c))
    return capped
