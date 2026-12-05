"""
Разовая диагностика: для вопроса ищем, на каком месте в полном
ранжировании (top 30) оказываются конкретные статьи, которых не было в
обычном top_k ответе query.py. Нужно понять, промах поиска или
документ(ы) реально плохо релевантны вопросу.

Запуск: python3 diag_rank.py
"""
from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Какие категории персональных данных выделяет закон — обычные, специальные, биометрические? Чем они отличаются по требованиям к защите?"
TARGETS = [
    ("ФЗ/152 ФЗ 2.pdf", "Статья 8"),
    ("ФЗ/152 ФЗ 2.pdf", "Статья 10.1"),
]

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=40)

print(f"Вопрос: {QUESTION}\n")
found = {t: None for t in TARGETS}
for i, r in enumerate(response.points, start=1):
    p = r.payload
    label = p.get("label", "")
    for (src, want_label) in TARGETS:
        if p.get("source_file") == src and label.startswith(want_label):
            if found[(src, want_label)] is None:
                found[(src, want_label)] = (i, r.score, p["citation"])
    marker = ""
    for (src, want_label) in TARGETS:
        if p.get("source_file") == src and label.startswith(want_label):
            marker = f"  <-- {want_label}"
    print(f"{i:2d}. score={r.score:.4f}  {p['citation']}{marker}")

print()
for (src, want_label), info in found.items():
    if info is None:
        print(f"{want_label} ({src}) НЕ найдена даже в топ-40.")
    else:
        rank, score, citation = info
        print(f"{want_label}: место №{rank} из 40, score={score:.4f}  ({citation})")
