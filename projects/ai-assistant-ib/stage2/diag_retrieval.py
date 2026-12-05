"""
Разовый диагностический скрипт: смотрим, на каком реальном месте в
ранжировании оказывается заведомо правильный чанк (Статья 3, 152-ФЗ —
именно там дано определение "персональные данные"), если расширить
top_k с 6 до 30. Нужен только чтобы понять, насколько сильно промахнулся
поиск bge-m3 — на пару позиций или на порядок.

Запуск: python3 diag_retrieval.py
"""
from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Что считается персональными данными согласно 152-ФЗ?"
TARGET_SOURCE = "ФЗ/152 ФЗ 2.pdf"
TARGET_LABEL = "Статья 3"

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=30)

print(f"Вопрос: {QUESTION}\n")
found_rank = None
for i, r in enumerate(response.points, start=1):
    p = r.payload
    is_target = p.get("source_file") == TARGET_SOURCE and p.get("label") == TARGET_LABEL
    if is_target:
        found_rank = i
    marker = "  <-- ЦЕЛЬ (определение персональных данных)" if is_target else ""
    print(f"{i:2d}. score={r.score:.4f}  {p['citation']}{marker}")

print()
if found_rank is None:
    print(f"Статья 3 (152-ФЗ) НЕ попала даже в топ-30 — поиск промахнулся очень сильно.")
else:
    print(f"Статья 3 (152-ФЗ) оказалась на месте №{found_rank} из 30 (при top_k=6 в query.py она отсекается).")
