from query import embed, QdrantClient, QDRANT_PATH, COLLECTION

QUESTION = "Какие меры защиты персональных данных предписывает приказ ФСТЭК №21 для информационных систем с 1-м уровнем защищённости?"

client = QdrantClient(path=QDRANT_PATH)
qvec = embed(QUESTION)
response = client.query_points(collection_name=COLLECTION, query=qvec, limit=300)
points = response.points

print(f"Всего найдено (limit=300): {len(points)}")
print("\nТоп-15:")
for i, p in enumerate(points[:15], 1):
    label = p.payload.get("label", "?")
    print(f"  {i}. score={p.score:.4f}  {label}")

print("\nПоиск чанка 'сводный перечень мер для уровень защищенности 1':")
found = False
for i, p in enumerate(points, 1):
    label = p.payload.get("label", "?")
    if "сводный перечень" in label and "уровень защищенности 1" in label:
        found = True
        print(f"  rank #{i}  score={p.score:.4f}  {label}  (текст: {len(p.payload.get('text',''))} симв.)")
if not found:
    print("  НЕ НАЙДЕНО в топ-300!")

print("\nВсе 'сводный перечень' чанки в топ-300 (любой уровень/класс):")
for i, p in enumerate(points, 1):
    label = p.payload.get("label", "?")
    if "сводный перечень" in label:
        print(f"  rank #{i}  score={p.score:.4f}  {label}")

print("\nПервые 5 чанков 'Приложение, мера' в топ-300:")
cnt = 0
for i, p in enumerate(points, 1):
    label = p.payload.get("label", "?")
    if label.startswith("Приложение, мера"):
        print(f"  rank #{i}  score={p.score:.4f}  {label}")
        cnt += 1
        if cnt >= 5:
            break
if cnt == 0:
    print("  НЕ НАЙДЕНО в топ-300!")
