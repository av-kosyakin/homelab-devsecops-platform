from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Какие меры защиты персональных данных предписывает приказ ФСТЭК №21 для информационных систем с 1-м уровнем защищённости?"

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=200)
points = response.points

print(f"Всего найдено (limit=200): {len(points)}")
print("\nТоп-15:")
for i, p in enumerate(points[:15], 1):
    label = p.payload.get("label", "?")
    print(f"  {i}. score={p.score:.4f}  {label}")

print("\nПоиск сводных чанков 'Приложение (сводная таблица':")
found_overview = False
for i, p in enumerate(points, 1):
    label = p.payload.get("label", "?")
    if "сводная таблица" in label:
        found_overview = True
        print(f"  rank #{i}  score={p.score:.4f}  {label}  (текст: {len(p.payload.get('text',''))} симв.)")
if not found_overview:
    print("  НЕ НАЙДЕНО в топ-200!")

print("\nПоиск чанков 'Приложение, мера' в топ-200:")
found_measure = False
for i, p in enumerate(points, 1):
    label = p.payload.get("label", "?")
    if label.startswith("Приложение, мера"):
        found_measure = True
        print(f"  rank #{i}  score={p.score:.4f}  {label}")
if not found_measure:
    print("  НЕ НАЙДЕНО в топ-200!")
