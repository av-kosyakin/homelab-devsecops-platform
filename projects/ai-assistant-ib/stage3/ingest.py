"""
Индексация PDF-документов из ./docs в локальный Qdrant.

Запуск (на реальном Маке, с запущенным Ollama):

    python3 ingest.py

Ничего, кроме Python и работающего Ollama (http://localhost:11434), не
требуется — Qdrant работает в локальном файловом режиме, Docker не нужен.
"""

import pathlib
import re
import sys
import time

import requests
from pypdf import PdfReader
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from chunking import chunk_document, Chunk, APPENDIX_MARKER_RE, _cap_chunk_size
from measure_tables import extract_measure_tables, build_chunk_dicts_from_table
import integrity
import content_filter as cf
import kb_store
import kb_register
import quota

DOCS_DIR = pathlib.Path(__file__).parent / "docs"
QDRANT_PATH = str(pathlib.Path(__file__).parent / "qdrant_data")
COLLECTION = "ib_docs_dev"   # контур разработки (stage3)

OLLAMA_URL = "http://localhost:11434"
EMBED_MODEL = "bge-m3"


def _looks_garbled(text: str) -> bool:
    """
    Грубая, но надёжная проверка: в нашем корпусе документов на русском
    языке доля кириллических букв среди всех букв должна быть подавляющей
    (на всех проверенных нормальных документах — 99%+). Если она ниже
    половины — это не "много терминов на латинице", а признак того, что
    PDF использует встроенный шрифт с нестандартной (битой) таблицей
    соответствия кодов символов: pypdf в этом случае извлекает текст, но
    это не текст, а каша из случайных латинских букв и символов (так было
    обнаружено у приказов ФСТЭК №235 и №239 — см. docs/README_OCR.md).
    """
    letters = re.findall(r"[A-Za-zА-Яа-яЁё]", text)
    if not letters:
        return False
    cyrillic = [c for c in letters if re.match(r"[А-Яа-яЁё]", c)]
    return (len(cyrillic) / len(letters)) < 0.5


def extract_text(pdf_path: pathlib.Path) -> str:
    if pdf_path.suffix.lower() == ".docx":   # 23.12.2026: база ТБ в DOCX (выгрузка СПС)
        import docx_text
        return docx_text.extract_text(pdf_path)
    reader = PdfReader(str(pdf_path))
    pages = []
    for page in reader.pages:
        pages.append(page.extract_text() or "")
    text = "\n".join(pages)

    # Два разных случая приводят к одному и тому же решению — OCR:
    #   1) PDF — скан без текстового слоя: pypdf возвращает пустоту.
    #   2) PDF выглядит нормальным, но встроенный шрифт даёт pypdf битую
    #      кодировку: текст извлекается, но это нечитаемая каша (см.
    #      _looks_garbled выше). Без этой проверки такой документ молча
    #      индексируется с мусорным содержимым — ошибки эмбеддинга иногда
    #      это ловят (слишком длинный повреждённый фрагмент), но далеко
    #      не всегда: большинство испорченных чанков эмбеддится "успешно",
    #      просто с бессмысленным содержимым.
    # В обоих случаях проверяем "рядом лежащий" файл с уже распознанным
    # через OCR текстом (см. docs/README_OCR.md) и используем его.
    if not text.strip() or _looks_garbled(text):
        ocr_path = pdf_path.with_suffix(".ocr.txt")
        if ocr_path.exists():
            ocr_text = ocr_path.read_text(encoding="utf-8")
            if ocr_text.strip():
                reason = "текстовый слой пуст" if not text.strip() else "текст повреждён (битая кодировка шрифта)"
                print(f"  ℹ {reason} — использован OCR-файл {ocr_path.name}")
                return ocr_text
    return text


def _longest_run_without_whitespace(text: str) -> int:
    # Проверка гипотезы: аномально длинный "кусок" без пробелов/переносов
    # (например, мусор от OCR или склеенная таблица) может вызывать сбой
    # токенизатора модели независимо от общей длины текста.
    longest = 0
    current = 0
    for ch in text:
        if ch.isspace():
            current = 0
        else:
            current += 1
            if current > longest:
                longest = current
    return longest


def embed(text: str, retries: int = 3) -> list:
    last_detail = None
    for attempt in range(1, retries + 1):
        try:
            resp = requests.post(
                f"{OLLAMA_URL}/api/embeddings",
                # Явно просим полный контекст bge-m3: без этого Ollama,
                # похоже, использует дефолтный num_ctx (видимо, около 2048),
                # и возвращает "the input length exceeds the context length"
                # даже на обычных по размеру фрагментах (см. STAGE2_PLAN.md).
                json={
                    "model": EMBED_MODEL,
                    "prompt": text,
                    "options": {"num_ctx": 8192},
                },
                timeout=120,
            )
        except requests.exceptions.RequestException as exc:
            last_detail = f"сетевая ошибка: {exc}"
            if attempt < retries:
                time.sleep(2 ** (attempt - 1))
                continue
            break

        if resp.status_code == 200:
            data = resp.json()
            vec = data.get("embedding")
            if vec:
                return vec
            last_detail = f"Ollama вернул 200, но без embedding: {data}"
        else:
            # Тело ответа часто содержит куда более конкретную причину,
            # чем голый "500 Internal Server Error" из raise_for_status().
            last_detail = f"HTTP {resp.status_code}: {resp.text[:1000]!r}"

        if attempt < retries:
            time.sleep(2 ** (attempt - 1))

    longest_run = _longest_run_without_whitespace(text)
    raise RuntimeError(
        f"{last_detail} (после {retries} попыток; длина текста {len(text)} симв.; "
        f"самый длинный фрагмент без пробелов: {longest_run} симв.; "
        f"начало текста: {text[:200]!r})"
    )


def doc_title_from_filename(filename: str) -> str:
    # "152 ФЗ 2.pdf" -> "152 ФЗ 2" — дальше можно поправить вручную
    # в metadata, если имя файла не совпадает с привычным названием
    # документа. Для первой версии этого достаточно: конкретный номер
    # статьи всё равно берётся из текста, а не из имени файла.
    # «1641 постановление от 08.10.2020___ТРЕБОВАНИЯ ОТБ МЕТРО.docx» -> «1641 постановление от 08.10.2020 — ТРЕБОВАНИЯ ОТБ МЕТРО»
    return re.sub(r"_{2,}", " — ", pathlib.Path(filename).stem)


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirm-changes", action="store_true",
                         help="Подтвердить обновление манифеста целостности для документов, "
                              "чей хеш изменился с прошлой индексации (см. integrity.py)")
    parser.add_argument("--allow-flagged", action="store_true",
                        help="Индексировать и фрагменты, отмеченные фильтром внедрённых "
                             "инструкций (только после ручной проверки quarantine_report.json)")
    args = parser.parse_args()

    if not DOCS_DIR.exists() or not any(DOCS_DIR.rglob("*.pdf")) and not any(DOCS_DIR.rglob("*.docx")):
        print(
            f"Не найдено ни одного PDF в {DOCS_DIR}.\n"
            "Положите туда копии тех же файлов, что загружены в коллекцию "
            "Open WebUI «ИБ - открытые документы», и запустите ingest.py снова."
        )
        return 1

    client = kb_store.get_client()  # сервер Qdrant (п. 7.3.2), а не локальный режим с pickle
    register = kb_register.load()
    skipped_unapproved = []

    pdf_files = sorted(list(DOCS_DIR.rglob("*.pdf")) + [p for p in DOCS_DIR.rglob("*.docx") if not p.name.startswith("~$")])
    print(f"Найдено {len(pdf_files)} документов (PDF, DOCX) в {DOCS_DIR}")

    all_points = []
    point_id = 0
    chunk_stats = {}
    quarantine = []
    scanned_chunks = 0

    for pdf_path in pdf_files:
        print(f"\n--- {pdf_path.relative_to(DOCS_DIR)} ---")
        text = extract_text(pdf_path)
        if not text.strip():
            print("  ⚠ пустой текст (возможно, скан без OCR) — пропущен")
            continue

        doc_title = doc_title_from_filename(pdf_path.name)
        rel_path = str(pdf_path.relative_to(DOCS_DIR))
        domain = kb_register.domain_of(rel_path, register.get("documents", {}).get(rel_path))

        # Индексируются только документы из реестра с совпадающей контрольной
        # суммой (пп. 7.2.1, 7.2.9): решение о включении принимает человек.
        reg_status = kb_register.status(rel_path, pdf_path, register)
        if reg_status != "approved":
            why = "не внесён в реестр" if reg_status == "unregistered" else "изменён после внесения в реестр"
            print(f"  🚫 пропущен: {why} (python3 kb_register.py add ...)")
            skipped_unapproved.append(rel_path)
            continue

        integrity_status = integrity.check_document(pdf_path, rel_path)
        if integrity_status == "changed" and not args.confirm_changes:
            print(
                f"  🚫 ВНИМАНИЕ: содержимое файла {rel_path} изменилось с прошлой "
                f"индексации (не совпадает с зафиксированным хешем в "
                f"corpus_manifest.json). Документ будет проиндексирован как обычно, "
                f"но манифест целостности НЕ обновлён — если это ожидаемое изменение "
                f"(обновлённая редакция документа), повторите запуск с флагом "
                f"--confirm-changes после того как убедитесь в источнике изменения."
            )

        # Для документов с таблицей "мера x уровень/класс" в приложении
        # (приказ №21, "Состав и содержание мер 117" и т.п.) структура
        # восстанавливается по сетке ячеек PDF (pdfplumber), а не обычным
        # текстовым regex-разбором — иначе пустые ячейки таблицы (мера не
        # применяется для уровня) неотличимы друг от друга, и для вопроса
        # вида "какие меры предписаны для уровня N" это может дать неверный
        # список. См. measure_tables.py.
        # сетка ячеек есть только у PDF; таблицы DOCX уже разобраны построчно в docx_text
        measure_tables = [] if pdf_path.suffix.lower() == ".docx" else extract_measure_tables(str(pdf_path), doc_title, rel_path)
        if measure_tables:
            text_for_regular = text
            m = APPENDIX_MARKER_RE.search(text)
            if m:
                text_for_regular = text[:m.start()]
            chunks = chunk_document(text_for_regular, doc_title, rel_path)
            for table in measure_tables:
                for d in build_chunk_dicts_from_table(table):
                    raw_chunk = Chunk(
                        doc_title=doc_title,
                        source_file=rel_path,
                        label=d["label"],
                        heading="",
                        text=d["text"],
                        chapter="",
                    )
                    chunks.extend(_cap_chunk_size(raw_chunk))
            print(f"  ✓ таблица мер по {measure_tables[0].column_kind} распознана через pdfplumber "
                  f"({len(measure_tables[0].rows)} мер, {len(measure_tables[0].column_labels)} столбцов)")
        else:
            chunks = chunk_document(text, doc_title, rel_path)

        # ---------- Фильтр внедрённых инструкций (п. 7.5.3, угроза № 2а) ----------
        kept = []
        for chunk in chunks:
            scanned_chunks += 1
            verdict = cf.scan_chunk(chunk.text)
            if verdict.blocked:
                quarantine.append(cf.quarantine_entry(rel_path, chunk.label, chunk.citation(), verdict))
                print(f"  🚫 КАРАНТИН: {chunk.label} — {verdict.summary()}")
                if not args.allow_flagged:
                    continue
            kept.append(chunk)
        chunks = kept

        chunk_stats[rel_path] = (len(chunks), chunks[0].label if chunks else "-")
        if integrity_status in ("new", "unchanged") or args.confirm_changes:
            integrity.record_document(pdf_path, rel_path, len(chunks))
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
                        "domain": domain,   # область знаний: ИБ / ТБ (21.12.2026)
                    },
                )
            )

    if not all_points:
        print("\nНичего не проиндексировано — проверьте PDF-файлы.")
        return 1

    import getpass
    import backup_kb
    who = getpass.getuser()
    vector_size = len(all_points[0].vector)
    if client.collection_exists(COLLECTION):
        # Перед пересозданием — снимок прежнего состояния (п. 7.2.9: восстановление на дату).
        snap = backup_kb.create(client, "автоматически перед переиндексацией (ingest.py)", who)
        print(f"\n💾 снимок прежней базы знаний: {snap}")
        client.delete_collection(COLLECTION)
    client.create_collection(
        collection_name=COLLECTION,
        vectors_config=VectorParams(size=vector_size, distance=Distance.COSINE),
    )
    for i in range(0, len(all_points), 256):  # пачками: лимит размера запроса сервера
        client.upsert(collection_name=COLLECTION, points=all_points[i:i + 256], wait=True)
    fp = kb_store.index_fingerprint(client)
    kb_store.register_index(fp, "переиндексация (ingest.py)", who)
    quota.log_event("kb_reindexed", who, points=fp["points"], skipped_unapproved=len(skipped_unapproved))

    print(f"\nГотово: {len(all_points)} чанков из {len(pdf_files)} файлов "
          f"записаны в Qdrant ({kb_store.QDRANT_URL}, коллекция '{COLLECTION}'); "
          f"эталон индекса зарегистрирован.")
    if skipped_unapproved:
        print(f"🚫 Пропущено документов вне реестра: {len(skipped_unapproved)}")
    print("\nРазметка по файлам (кол-во чанков / метка первого чанка):")
    for name, (count, first_label) in chunk_stats.items():
        print(f"  {name}: {count} / {first_label}")

    cf.save_quarantine_report(quarantine, source="ingest", scanned=scanned_chunks,
                              allowed=args.allow_flagged)
    if quarantine:
        state = "ПРОИНДЕКСИРОВАНЫ (--allow-flagged)" if args.allow_flagged else "НЕ проиндексированы"
        print(f"\n🚫 Фрагментов с признаками внедрённых инструкций: {len(quarantine)} — {state}. "
              f"Подробности: {cf.QUARANTINE_REPORT_PATH.name}")
    else:
        print(f"\n🛡️ Фильтр внедрённых инструкций: {scanned_chunks} фрагментов, подозрительных нет.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
