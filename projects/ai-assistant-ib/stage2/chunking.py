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
NUMBERED_CLAUSE_RE = re.compile(
    r"(?m)^\s*(\d{1,2}(?:\.\d{1,2}){1,3})\.?\s+(?=[А-ЯA-Z(])"
)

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


def _split_by_numbered_clauses(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    matches = list(NUMBERED_CLAUSE_RE.finditer(text))
    # Нужно хотя бы несколько совпадений, иначе это, скорее всего, случайные
    # цифры в тексте, а не настоящая нумерация пунктов.
    if len(matches) < 5:
        return []

    chunks: List[Chunk] = []
    for i, m in enumerate(matches):
        start = m.start()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        body = text[start:end].strip()
        if len(body) < MIN_CHUNK_CHARS:
            continue
        clause_num = m.group(1)
        chunks.append(
            Chunk(
                doc_title=doc_title,
                source_file=source_file,
                label=f"п. {clause_num}",
                heading="",
                text=body,
            )
        )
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


def chunk_document(text: str, doc_title: str, source_file: str) -> List[Chunk]:
    """
    Пытается разобрать документ по убывающей точности:
    Статья → нумерованный пункт → запасной вариант по символам.
    Возвращает список Chunk с метаданными, которые заполнил код,
    а не модель.
    """
    chunks = _split_by_statya(text, doc_title, source_file)
    if chunks:
        return chunks

    chunks = _split_by_numbered_clauses(text, doc_title, source_file)
    if chunks:
        return chunks

    return _split_fallback(text, doc_title, source_file)
