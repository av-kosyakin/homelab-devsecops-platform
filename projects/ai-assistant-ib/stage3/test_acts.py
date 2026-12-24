"""Тесты актов: полный перебор правил, соответствие шаблонов, дословность цитат.
    python3 test_acts.py              # правила и сборка
    python3 test_acts.py --docs docs  # дополнительно: цитаты сверяются с PDF базы знаний
"""
import copy
import io
import itertools
import re
import sys
import zipfile
from pathlib import Path

import acts_build as ab
import acts_rules as ar
import docx_fill

fails = 0


def ok(cond, name):
    global fails
    if not cond:
        fails += 1
        print("FAIL", name)


# 1. ПП № 1119: независимая запись условий пунктов 9–12 («при наличии хотя бы одного из условий»)
def oracle(t, cat, emp_only, n):
    more, less = (not emp_only and n > 100000), (emp_only or n < 100000)
    p9 = (t == 1 and cat in ("special", "bio", "other")) or (t == 2 and cat == "special" and more)
    p10 = ((t == 1 and cat == "public") or (t == 2 and cat == "special" and less) or (t == 2 and cat == "bio") or (t == 2 and cat == "public" and more)
           or (t == 2 and cat == "other" and more) or (t == 3 and cat == "special" and more))
    p11 = ((t == 2 and cat == "public" and less) or (t == 2 and cat == "other" and less) or (t == 3 and cat == "special" and less) or (t == 3 and cat == "bio")
           or (t == 3 and cat == "other" and more))
    p12 = (t == 3 and cat == "public") or (t == 3 and cat == "other" and less)
    hit = [lv for lv, p in ((1, p9), (2, p10), (3, p11), (4, p12)) if p]
    assert len(hit) == 1, (t, cat, emp_only, n, hit)
    return hit[0]


cnt = 0
for t, cat, n in itertools.product((1, 2, 3), ar.CATS, (0, 1, 99999, 100001, 5000000)):
    r = ar.calc_1119(t, {cat: {"employees": n == 0, "others": n}})
    ok(r["level"] == oracle(t, cat, n == 0, n), f"1119 {t} {cat} {n}")
    ok(re.search(r"пункта (\d+)", r["decisive"][0]["ref"]).group(1) == str(8 + r["level"]), f"1119 ссылка {t} {cat} {n}")
    cnt += 1
for t, a, b, n, m in itertools.product((1, 2, 3), ("special", "bio", "other"), ("special", "bio", "other"), (0, 500, 200000), (0, 500, 200000)):
    if a != b:
        r = ar.calc_1119(t, {a: {"employees": n == 0, "others": n}, b: {"employees": m == 0, "others": m}})
        ok(r["level"] == min(oracle(t, a, n == 0, n), oracle(t, b, m == 0, m)), f"1119 сочетание {t} {a} {b}")
        cnt += 1
ok(ar.calc_1119(3, {"other": {"employees": False, "others": 100000}})["notes"], "ровно 100 000 — замечание")
ok(ar.calc_1119(3, {"other": {"employees": False, "others": 60000}, "special": {"employees": False, "others": 60000}})["notes"], "сумма больше 100 000 — замечание")
ok([len(ar.requirements_1119(x)) for x in (4, 3, 2, 1)] == [4, 5, 6, 8], "требования накапливаются")

# 2. Приказ № 117: таблица 2, уровень значимости, ДСП, несколько видов информации, инфраструктура
T2 = {("УЗ1", s): 1 for s in ar.SCALES} | {("УЗ2", "федеральный"): 1, ("УЗ2", "региональный"): 2, ("УЗ2", "объектовый"): 2,
                                         ("УЗ3", "федеральный"): 2, ("УЗ3", "региональный"): 3, ("УЗ3", "объектовый"): 3}
for k, c, d, dsp, s in itertools.product(ar.DAMAGE, ar.DAMAGE, ar.DAMAGE, (False, True), ar.SCALES):
    uz = 1 if dsp or "высокая" in (k, c, d) else 2 if "средняя" in (k, c, d) else 3
    r = ar.calc_117([{"name": "x", "scale": s, "kinds": [{"name": "i", "dsp": dsp, "k": k, "c": c, "d": d}]}])
    ok(r["best"] == T2[(f"УЗ{uz}", s)] and r["objects"][0]["uz"] == uz, f"117 {k}{c}{d}{dsp}{s}")
    cnt += 1
low, high = {"name": "a", "k": "низкая", "c": "низкая", "d": "низкая"}, {"name": "b", "k": "низкая", "c": "низкая", "d": "высокая"}
ok(ar.calc_117([{"name": "x", "scale": "объектовый", "kinds": [low, high]}])["best"] == 1, "117 итоговый УЗ по наивысшему")
ok(ar.calc_117([{"name": "x", "scale": "объектовый", "kinds": [high]}], 2)["blocked"], "117 класс выше инфраструктуры")
ok(not ar.calc_117([{"name": "x", "scale": "объектовый", "kinds": [low]}], 2)["blocked"], "117 класс ниже инфраструктуры допустим")

# 2а. Экспертные оценки 0–9: среднее и степень проверяются точной дробью
from fractions import Fraction  # noqa: E402
ok([ar.degree(x) for x in range(10)] == [3, 3, 3, 3, 2, 2, 2, 1, 1, 1], "шкала 0–3 / 4–6 / 7–9")
for n in range(1, 6):
    for sc in itertools.combinations_with_replacement(range(10), n):
        avg = Fraction(sum(sc), n)
        want = 1 if avg >= Fraction(13, 2) else 2 if avg >= Fraction(7, 2) else 3
        v, _, tie = ar.expert_average(list(sc))
        ok(ar.degree(v) == want and abs(v - avg) <= Fraction(1, 2) and tie == (avg in (Fraction(7, 2), Fraction(13, 2))), f"среднее {sc}")
        cnt += 1
for bad in (-1, 10, 2.5, None):
    try:
        ar.expert_average([bad]); ok(False, f"оценка {bad} должна отклоняться")
    except (ValueError, TypeError):
        pass
E = lambda k, c, d: [{"k": a, "c": b, "d": e} for a, b, e in zip(k, c, d)]  # noqa: E731
r = ar.calc_experts(E([3, 1, 2, 3, 1], [0, 2, 1, 1, 3], [2, 3, 3, 1, 0]), "региональный")
ok((r["uz"], r["cls"], r["notes"]) == (3, 3, []) and [p["value"] for p in r["props"].values()] == [2, 1, 2], "все оценки низкие: УЗ 3, К3")
ok(ar.calc_experts(E([5], [3], [3]), "региональный")["cls"] == 2, "одна «средняя» → УЗ 2, К2")
ok(ar.calc_experts(E([8], [3], [3]), "объектовый")["cls"] == 1, "одна «высокая» → УЗ 1, К1")
ok(ar.calc_experts(E([3], [3], [3]), "объектовый", dsp=True)["cls"] == 1, "ДСП → УЗ 1 → К1")
ok(ar.calc_experts(E([9, 1, 1], [1] * 3, [1] * 3), "объектовый")["notes"], "высокая оценка, потерянная при усреднении, — замечание")
ok(ar.calc_experts(E([3, 4], [3] * 2, [3] * 2), "объектовый")["notes"], "среднее на границе — замечание")
ok(ar.calc_experts(E([9], [3], [3]), "объектовый", itki_class=2)["blocked"], "класс выше инфраструктуры")

# 3. Сборка docx
f = ab.EXAMPLE
r1, r2 = ar.calc_1119(f["тип_угроз"], f["категории"]), ar.calc_experts(f["оценки"], f["масштаб"])
part = lambda b, rx: [n for n in zipfile.ZipFile(io.BytesIO(b)).namelist() if re.fullmatch(rx, n)]  # noqa: E731
dom = lambda b: docx_fill.minidom.parseString(zipfile.ZipFile(io.BytesIO(b)).read("word/document.xml"))  # noqa: E731
doc_text = lambda b: "\n".join(docx_fill._text(p) for p in docx_fill._els(dom(b), "p"))  # noqa: E731


def table_ok(b):
    """Сетка каждой таблицы согласована: сумма ширин ячеек строки в столбцах = числу столбцов сетки."""
    for t in docx_fill._els(dom(b), "tbl"):
        n = len(docx_fill._els(docx_fill._els(t, "tblGrid")[0], "gridCol"))
        for tr in docx_fill._els(t, "tr"):
            span = [docx_fill._els(tc, "gridSpan") for tc in docx_fill._els(tr, "tc")]
            if sum(int(g[0].getAttributeNS(docx_fill.W, "val")) if g else 1 for g in span) != n:
                return False
    return True


for name, (data, missing) in {"1119": ab.build_1119(f, r1), "117": ab.build_117(f, r2)}.items():
    ok(not missing, f"{name}: пример заполнен целиком, осталось {missing}")
    ok("{{" not in doc_text(data), f"{name}: метки остались в тексте")
    ok("»»" not in doc_text(data), f"{name}: двойная кавычка")
    ok(any(b"PAGE" in zipfile.ZipFile(io.BytesIO(data)).read(h) for h in part(data, r"word/header\d*\.xml")), f"{name}: номера страниц сохранились")
    ok("П.П.\u00a0Образцов" in doc_text(data), f"{name}: фамилия в грифе")
    ok(doc_text(data).count("Образцов") == 2, f"{name}: председатель утверждает акт и отдельно не подписывает")
ok("4 (УЗ 4)" in doc_text(ab.build_1119(f, r1)[0]) and "менее 100 000" in doc_text(ab.build_1119(f, r1)[0]), "1119: уровень и объем в тексте акта")
ok("средний (УЗ 2)" in doc_text(ab.build_117(f, r2)[0]) and "0–3 – низкая" in doc_text(ab.build_117(f, r2)[0]), "117: УЗ в тексте акта")
for n in (1, 3, 8, 12):
    g = copy.deepcopy(f)
    g["комиссия"] = [{"роль": ab.ROLES[2], "должность": "специалист", "фио": f"Учебный А.{chr(1040 + i)}."} for i in range(n)]
    g["оценки"] = E([3] * n, [2] * n, [3] * n)
    ok(table_ok(ab.build_117(g, ar.calc_experts(g["оценки"], g["масштаб"]))[0]), f"117: таблица на {n} экспертов")
g = copy.deepcopy(f); g["справка"] = False
ok("Справка к акту" not in doc_text(ab.build_117(g, r2)[0]) and "п. 72" not in doc_text(ab.build_117(g, r2)[0]), "без справки")
g = copy.deepcopy(f); g.update({"сокращение": "", "система": "A <b> & {{номер}}\x01"})
data, missing = ab.build_1119(g, r1)
ok(missing == ["сокращение"] and docx_fill.BLANK in doc_text(data), f"пустое поле помечено {missing}")
ok("A <b> & { {номер} }" in doc_text(data), "ввод пользователя не читается как метка и разметка")
# метка, разбитая Word на фрагменты
x = docx_fill.minidom.parseString(f'<w:body xmlns:w="{docx_fill.W}"><w:p><w:r><w:t>до {{{{си</w:t></w:r><w:r><w:t>сте</w:t></w:r><w:r><w:t>ма}}}} после</w:t></w:r></w:p></w:body>')
docx_fill._process(x.documentElement, {"система": "ИС"}, set())
ok(docx_fill._text(x.documentElement) == "до ИС после", "разбитая метка: " + docx_fill._text(x.documentElement))

# 4. Дословность цитат
if "--docs" in sys.argv:
    from pypdf import PdfReader
    root = Path(sys.argv[sys.argv.index("--docs") + 1])
    norm = lambda s: re.sub(r"\s+", " ", re.sub(r"\s*Страница \d+ из \d+\s*", " ", s)).strip().lower()  # noqa: E731
    def pdf(p):
        t = "\n".join((x.extract_text() or "") for x in PdfReader(str(p)).pages)
        return norm(re.sub(r'Постановление Правительства РФ от 01\.11\.2012 N 1119\s*\n"Об утверждении[^\n]*\n\s*обраб\.\.\.', " ", t))
    t1, t2 = pdf(root / "ПП РФ/1119 ПП.pdf"), pdf(root / "Приказы ФСТЭК /117 приказ ФСТЭК .pdf")
    for _, ref, q in ar.REQ_1119:
        ok(norm(q).removeprefix("необходимо, ") in t1, f"цитата ПП 1119 {ref}")
    for s, q in ar.SCALE_TEXT.items():
        ok(norm(q) in t2, f"цитата 117 масштаб {s}")
    for cl, items in ar.CONSEQ_117.items():
        for ref, q in items:
            ok(norm(q.split(" — ", 1)[-1].replace("защита ", "")) in t2, f"цитата 117 К{cl} {ref}")
    print("цитаты сверены с PDF")
print(f"{'PASS' if not fails else 'FAIL'} test_acts: сочетаний правил {cnt}, ошибок {fails}")
sys.exit(1 if fails else 0)
