"""
Проверка гипотезы: после разбиения таблицы мер приказа №21 на 108 мелких
чанков (по одной мере), не стали ли они слишком "узкими" по смыслу,
чтобы попадать в топ выдачи для широких вопросов вида "какие меры
предписаны для уровня N" — по сравнению с более длинными абзацами
основного текста (classes/уровни доверия СЗИ).

Запуск: python3 diag_rank2.py
"""
from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Какие меры защиты персональных данных предписывает приказ ФСТЭК №21 для информационных систем с 1-м уровнем защищённости?"

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=80)

print(f"Вопрос: {QUESTION}\n")
measure_ranks = []
for i, r in enumerate(response.points, start=1):
    p = r.payload
    label = p.get("label", "")
    is_measure = p.get("source_file", "").startswith("Приказы ФСТЭК /21") and "Приложение, мера" in label
    if is_measure:
        measure_ranks.append((i, r.score, label))
    if i <= 15 or is_measure:
        marker = "  <-- МЕРА ИЗ ПРИЛОЖЕНИЯ" if is_measure else ""
        print(f"{i:3d}. score={r.score:.4f}  {p['citation']}{marker}")

print(f"\nВсего найдено мер из приложения приказа №21 в топ-80: {len(measure_ranks)}")
if measure_ranks:
    print("Их места:", ", ".join(f"№{rank}({label})" for rank, score, label in measure_ranks[:20]))
else:
    print("Ни одна мера из приложения (ИАФ/УПД/ОПС/ЗНИ и т.д.) не попала даже в топ-80.")
