"""
Запрос к кастомному RAG-конвейеру (Этап 2).

Запуск:

    python3 query.py "Что считается персональными данными согласно 152-ФЗ?"

Что делает иначе, чем Open WebUI на Этапе 1 (см. test_results.md про
находки, которые это должно исправить):

1. Модели показываются только пронумерованные метки [1], [2], ... —
   ей запрещено печатать номер статьи/пункта текстом от себя.
2. После генерации код сам заменяет [N] на реальные метаданные чанка
   (документ, статья/пункт) — этот номер никогда не проходит через
   языковую модель, поэтому модель не может его перепутать.
3. Отдельно проверяется, не проскочили ли в ответе "статья N" / "пункт N"
   мимо системы меток — то есть модель всё-таки сама что-то придумала.
   Такие места подсвечиваются отдельно, а не остаются незамеченными.
"""

import re
import sys
from typing import List, Set, Tuple

import requests
from qdrant_client import QdrantClient

QDRANT_PATH = "qdrant_data"
COLLECTION = "ib_docs"
OLLAMA_URL = "http://localhost:11434"
EMBED_MODEL = "bge-m3"
CHAT_MODEL = "qwen3:8b"
TOP_K = 8  # было 6 — диагностика показала, что релевантный чанк иногда на 1-2 позиции ниже отсечки

SYSTEM_PROMPT = """Ты — ассистент по вопросам информационной безопасности.
Тебе показывают пронумерованные фрагменты документов вида:

[1] (Источник: ...)
<текст фрагмента>

[2] (Источник: ...)
<текст фрагмента>

ПРАВИЛА (обязательны, без исключений):
1. Отвечай ТОЛЬКО на основе показанных фрагментов. Если ответа в них нет —
   прямо скажи "В предоставленных документах нет ответа на этот вопрос",
   не пытайся угадать или дополнить из общих знаний.
2. Когда ссылаешься на конкретный фрагмент, используй ТОЛЬКО метку вида
   [1], [2] и т.д. — НИКОГДА не пиши сам номер статьи, пункта или части
   текстом (не пиши "статья 3", "согласно пункту 4" и т.п.) — только [N].
   Код подставит реальный номер статьи после твоего ответа по метке.
3. Если нужно дать прямую цитату — цитируй дословно из показанного
   фрагмента, рядом ставь метку [N].
4. Не придумывай категории, примеры или классификации, которых нет
   дословно в показанных фрагментах.
5. Если ты не уверен в ответе или фрагменты неполные — так и напиши в
   ответе, а не только во внутренних рассуждениях.
"""

CITATION_TAG_RE = re.compile(r"\[(\d+)\]")
# Сканируем финальный ответ на случай, если модель всё-таки написала
# номер статьи/пункта сама, в обход системы меток.
FREEFORM_REF_RE = re.compile(
    r"(?:статья|статье|статьи|статью|пункт[а-я]*|част[а-я]+|ст\.|п\.|пп\.)"
    r"\s*№?\s*\d+(?:\.\d+)*(?:\s*(?:,|и)\s*\d+(?:\.\d+)*)*",
    re.IGNORECASE,
)


def embed(text: str) -> list:
    resp = requests.post(
        f"{OLLAMA_URL}/api/embeddings",
        json={"model": EMBED_MODEL, "prompt": text},
        timeout=120,
    )
    resp.raise_for_status()
    vec = resp.json().get("embedding")
    if not vec:
        raise RuntimeError("Ollama не вернул эмбеддинг для вопроса")
    return vec


def retrieve(client: QdrantClient, question: str, top_k: int = TOP_K):
    qvec = embed(question)
    # В qdrant-client 1.10+ client.search() устарел, а в 1.20 убран совсем —
    # актуальный метод query_points() возвращает объект с полем .points.
    response = client.query_points(collection_name=COLLECTION, query=qvec, limit=top_k)
    return response.points


def build_context(results) -> str:
    blocks = []
    for i, r in enumerate(results, start=1):
        p = r.payload
        blocks.append(f"[{i}] (Источник: {p['citation']})\n{p['text']}")
    return "\n\n".join(blocks)


def call_chat(context: str, question: str) -> str:
    user_msg = f"Фрагменты документов:\n\n{context}\n\nВопрос: {question}"
    resp = requests.post(
        f"{OLLAMA_URL}/api/chat",
        json={
            "model": CHAT_MODEL,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_msg},
            ],
            "stream": False,
            # Без явного num_ctx Ollama, похоже, использует дефолтный
            # контекст (~2048 токенов) — системный промпт + несколько
            # фрагментов легко его превышают, и модель может молча не
            # увидеть часть (или вообще ничего) из показанных источников.
            # Это ровно та же причина, что ломала /api/embeddings в ingest.py.
            "options": {"num_ctx": 32768},
        },
        timeout=600,
    )
    resp.raise_for_status()
    return resp.json()["message"]["content"]


def substitute_citations(answer: str, results) -> Tuple[str, Set[int]]:
    """Заменяет [N] на реальные метаданные чанка. Возвращает (текст, набор
    использованных индексов) — индексы нужны дальше для отчёта."""
    used = set()

    def repl(m: re.Match) -> str:
        idx = int(m.group(1))
        if 1 <= idx <= len(results):
            used.add(idx)
            citation = results[idx - 1].payload["citation"]
            return f"[{idx} — {citation}]"
        return m.group(0)  # индекс вне диапазона — оставляем как есть, подозрительно

    return CITATION_TAG_RE.sub(repl, answer), used


def find_freeform_references(answer_with_citations: str) -> list:
    """Ищет "статья N"/"пункт N", которые модель написала САМА, а не через
    систему меток [N]. Делается на тексте ПОСЛЕ подстановки меток — то есть
    настоящие подстановки вида "[1 — 152-ФЗ, Статья 3]" уже содержат "Статья 3"
    как часть вставленной нами строки, поэтому их нужно исключить из поиска,
    а не считать подозрительными."""
    # Вырезаем сами вставленные нами фрагменты "[N — ...]" перед поиском,
    # чтобы не принять нашу же подстановку за самодеятельность модели.
    cleaned = re.sub(r"\[\d+\s*—[^\]]*\]", "", answer_with_citations)
    return FREEFORM_REF_RE.findall(cleaned)


def main() -> int:
    if len(sys.argv) < 2:
        print('Использование: python3 query.py "ваш вопрос"')
        return 1
    question = " ".join(sys.argv[1:])

    client = QdrantClient(path=QDRANT_PATH)
    if not client.collection_exists(COLLECTION):
        print("Коллекция не найдена — сначала запустите: python3 ingest.py")
        return 1

    results = retrieve(client, question)
    if not results:
        print("Ничего не найдено в индексе по этому вопросу.")
        return 0

    context = build_context(results)
    print("=" * 70)
    print(f"Размер контекста: {len(context)} симв. (+ системный промпт "
          f"~{len(SYSTEM_PROMPT)} симв., num_ctx=32768)")
    print("НАЙДЕННЫЕ ИСТОЧНИКИ:")
    for i, r in enumerate(results, start=1):
        print(f"  [{i}] {r.payload['citation']}  (score={r.score:.3f})")
    print("=" * 70)

    raw_answer = call_chat(context, question)
    final_answer, used = substitute_citations(raw_answer, results)

    print("\nОТВЕТ:\n")
    print(final_answer)

    unused = set(range(1, len(results) + 1)) - used
    if unused:
        print(f"\n(Найдены, но не использованы моделью в ответе: "
              f"{', '.join(f'[{i}]' for i in sorted(unused))})")

    suspicious = find_freeform_references(final_answer)
    if suspicious:
        print("\n⚠ ВНИМАНИЕ — модель упомянула следующее САМОСТОЯТЕЛЬНО, "
              "в обход системы меток [N], и это НЕ подтверждено кодом "
              "(требует ручной проверки по первоисточнику):")
        for s in suspicious:
            print(f"  - «{s}»")
    else:
        print("\n✓ Проверка пройдена: все числовые ссылки в ответе пришли "
              "через систему меток [N], ни одной самостоятельно написанной "
              "моделью ссылки на статью/пункт не найдено.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
