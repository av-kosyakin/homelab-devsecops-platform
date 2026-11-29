"""
Индексация PDF-документов из ./docs в локальный Qdrant.

Запуск (на реальном Маке, с запущенным Ollama):

    python3 ingest.py

Ничего, кроме Python и работающего Ollama (http://localhost:11434), не
требуется — Qdrant работает в локальном файловом режиме, Docker не нужен.
"""

import pathlib
import sys

import requests
from pypdf import PdfReader
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from chunking import chunk_document

DOCS_DIR = pathlib.Path(__file__).parent / "docs"
QDRANT_PATH = str(pathlib.Path(__file__).parent / "qdrant_data")
COLLECTION = "ib_docs"

OLLAMA_URL = "http://localhost:11434"
EMBED_MODEL = "bge-m3"


def extract_text(pdf_path: pathlib.Path) -> str:
    reader = PdfReader(str(pdf_path))
    pages = []
    for page in reader.pages:
        pages.append(page.extract_text() or "")
    return "\n".join(pages)


def embed(text: str) -> list:
    resp = requests.post(
        f"{OLLAMA_URL}/api/embeddings",
        json={"model": EMBED_MODEL, "prompt": text},
        timeout=120,
    )
    resp.raise_for_status()
    data = resp.json()
    vec = data.get("embedding")
    if not vec:
        raise RuntimeError(f"Ollama не вернул эмбеддинг: {data}")
    return vec


def doc_title_from_filename(filename: str) -> str:
    # "152 ФЗ 2.pdf" -> "152 ФЗ 2" — дальше можно поправить вручную
    # в metadata, если имя файла не совпадает с привычным названием
    # документа. Для первой версии этого достаточно: конкретный номер
    # статьи всё равно берётся из текста, а не из имени файла.
    return pathlib.Path(filename).stem


def main() -> int:
    if not DOCS_DIR.exists() or not any(DOCS_DIR.glob("*.pdf")):
        print(
            f"Не найдено ни одного PDF в {DOCS_DIR}.\n"
            "Положите туда копии тех же файлов, что загружены в коллекцию "
            "Open WebUI «ИБ - открытые документы», и запустите ingest.py снова."
        )
        return 1

    client = QdrantClient(path=QDRANT_PATH)

    pdf_files = sorted(DOCS_DIR.glob("*.pdf"))
    print(f"Найдено {len(pdf_files)} PDF-файлов в {DOCS_DIR}")

    all_points = []
    point_id = 0
    chunk_stats = {}

    for pdf_path in pdf_files:
        print(f"\n--- {pdf_path.name} ---")
        text = extract_text(pdf_path)
        if not text.strip():
            print("  ⚠ пустой текст (возможно, скан без OCR) — пропущен")
            continue

        doc_title = doc_title_from_filename(pdf_path.name)
        chunks = chunk_document(text, doc_title, pdf_path.name)
        chunk_stats[pdf_path.name] = (len(chunks), chunks[0].label if chunks else "-")
        print(f"  {len(chunks)} чанков, тип разметки первого чанка: "
              f"{chunks[0].label if chunks else 'нет'}")

        for chunk in chunks:
            point_id += 1
            try:
                vector = embed(chunk.text)
            except Exception as exc:  # noqa: BLE001
                print(f"  ⚠ ошибка эмбеддинга чанка {point_id} ({chunk.label}): {exc}")
                continue
            all_points.append(
                PointStruct(
                    id=point_id,
                    vector=vector,
                    payload={
                        "doc_title": chunk.doc_title,
                        "source_file": chunk.source_file,
                        "label": chunk.label,
                        "heading": chunk.heading,
                        "chapter": chunk.chapter,
                        "citation": chunk.citation(),
                        "text": chunk.text,
                    },
                )
            )

    if not all_points:
        print("\nНичего не проиндексировано — проверьте PDF-файлы.")
        return 1

    vector_size = len(all_points[0].vector)
    if client.collection_exists(COLLECTION):
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
    )
    client.upsert(collection_name=COLLECTION, points=all_points)

    print(f"\nГотово: {len(all_points)} чанков из {len(pdf_files)} файлов "
          f"записаны в Qdrant ({QDRANT_PATH}, коллекция '{COLLECTION}').")
    print("\nРазметка по файлам (кол-во чанков / метка первого чанка):")
    for name, (count, first_label) in chunk_stats.items():
        print(f"  {name}: {count} / {first_label}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
