"""
Диагностика (по аналогии с diag_rank.py / diag_retrieval.py): на каком
реальном месте в ранжировании bge-m3 оказывается заведомо правильный
чанк — Статья 2, 187-ФЗ (даёт в подпункте 7 определение "объекты
критической информационной инфраструктуры"), — для вопроса, на который
модель вместо неё сослалась на приказ ФСТЭК №239.

Проверяем сразу оба экземпляра статьи (187-ФЗ ингестирован дважды, из
двух разных PDF — "187 ФЗ.pdf" и "187 ФЗ КИИ .pdf"), чтобы увидеть,
не мешают ли они друг другу.

Запуск: python3 diag_rank5.py
"""
from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Что такое объект критической информационной инфраструктуры согласно 187-ФЗ?"
# После фикса в chunking.py (05.12.2026) "Статья 2" режется на подпункты;
# дубликат "187 ФЗ.pdf" исключён из корпуса (см. docs_excluded_duplicates/).
TARGETS = [
    ("ФЗ/187 ФЗ КИИ .pdf", "Статья 2, подпункт 7"),
    ("ФЗ/187 ФЗ КИИ .pdf", "Статья 2 (все понятия целиком)"),
]

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=50)
points = response.points

print(f"Вопрос: {QUESTION}\n")
print("Топ-10 по score:")
for i, p in enumerate(points[:10], 1):
    sf = p.payload.get("source_file", "?")
    label = p.payload.get("label", "?")
    print(f"  {i:2d}. score={p.score:.4f}  {sf} — {label}")

print("\nПоиск целевых чанков (Статья 2, обе версии 187-ФЗ) среди топ-50:")
for sf, label in TARGETS:
    found = False
    for i, p in enumerate(points, 1):
        if p.payload.get("source_file") == sf and p.payload.get("label") == label:
            print(f"  {sf} / {label}: место {i}, score={p.score:.4f}")
            found = True
            break
    if not found:
        print(f"  {sf} / {label}: НЕ попал даже в топ-50")
