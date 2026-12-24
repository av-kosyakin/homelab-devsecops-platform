"""acts_build.py — данные анкеты → данные для шаблона → docx по шаблону. Без Streamlit и без модели."""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path

import acts_rules as ar
import docx_fill

TPL = Path(__file__).resolve().parent / "templates"
LAB_MARK = "ПРОЕКТ. Сформирован на лабораторном стенде по вымышленным данным. Юридической силы не имеет."
ROLES = ["Председатель", "Заместитель председателя", "Член комиссии"]
SYSTEM_TYPES = ["иная информационная система государственного унитарного предприятия", "государственная информационная система",
                "иная информационная система государственного органа", "иная информационная система государственного учреждения"]
COMMON = ("город", "год", "организация", "система", "сокращение", "утверждает_должность", "утверждает_фио")
SHORT = {"special": "специальные", "bio": "биометрические", "other": "иные", "public": "общедоступные"}
NBSP = "\u00a0"


def sign_name(fio: str) -> str:
    """«Образцов П.П.» → «П.П. Образцов» (в списке комиссии и в подписи порядок разный)."""
    m = re.fullmatch(r"\s*([А-ЯЁA-Z][\w-]+)\s+((?:[А-ЯЁA-Z]\.\s*){1,2})", fio or "")
    return f"{m.group(2).replace(' ', '')}{NBSP}{m.group(1)}" if m else (fio or "").strip()


def ordered(commission: list) -> list:
    """Члены комиссии в порядке ролей; номер эксперта — порядковый номер в этом списке."""
    rows = [x for r in ROLES for x in commission if x.get("роль") == r]
    return [dict(x, номер=i) for i, x in enumerate(rows, 1)]


def _safe(x):
    """Фигурные скобки из пользовательского ввода не должны читаться как метки шаблона."""
    if isinstance(x, str):
        return x.replace("{{", "{ {").replace("}}", "} }").strip()
    if isinstance(x, list):
        return [_safe(i) for i in x]
    if isinstance(x, dict):
        return {k: _safe(v) for k, v in x.items()}
    return x


def _base(form: dict, notes: list, order_key: str, calc: list, conseq: list) -> dict:
    d = {k: form.get(k) or "" for k in COMMON}
    d["год"] = str(form.get("год") or "")
    d["приказ"] = form.get(order_key) or ""
    com = ordered(form.get("комиссия", []))
    lists = {}
    for key, role in (("председатель", ROLES[0]), ("заместители", ROLES[1]), ("члены", ROLES[2])):
        lists[key] = [{"фио": x["фио"].replace(" ", NBSP), "должность": x["должность"], "номер": str(x["номер"]),
                       "подпись": sign_name(x["фио"]), "должность_с": x["должность"][:1].upper() + x["должность"][1:]} for x in com if x["роль"] == role]
    boss = sign_name(form.get("утверждает_фио", "")).replace(NBSP, " ")
    # если председатель сам утверждает акт, отдельной подписи под ним нет
    d |= lists | {"подпись_председателя": [x for x in lists["председатель"] if x["подпись"].replace(NBSP, " ") != boss],
                  "подпись_заместителей": lists["заместители"], "подпись_членов": lists["члены"]}
    d["утверждает_фио"] = sign_name(d["утверждает_фио"])
    d["организация_кав"] = d["организация"] if d["организация"].endswith("»") else d["организация"] and d["организация"] + "»"   # без «»»»
    annex = bool(form.get("справка"))
    d |= {"пометка": LAB_MARK, "версия_правил": ar.RULES_VERSION, "сформировано": dt.datetime.now().strftime("%d.%m.%Y %H:%M"), "справка": annex,
          "расчет": calc if annex else [], "следствия": conseq if annex else [], "замечания": notes if annex else [], "есть_замечания": annex and bool(notes)}
    return d


def _count(v: dict) -> str:
    n = int(v.get("others", 0) or 0)
    return "только работники оператора" if n == 0 else "менее 100 000" if n < ar.LIMIT else "более 100 000" if n > ar.LIMIT else "100 000"


def build_1119(form: dict, res: dict) -> tuple[bytes, list]:
    cats = {k: v for k, v in form["категории"].items() if v.get("employees") or v.get("others")}
    keys = [k for k in ar.CATS if k in cats]
    emp, oth = any(v.get("employees") for v in cats.values()), any(v.get("others") for v in cats.values())
    counts = {_count(cats[k]) for k in keys}
    if not oth:
        volume = "обработка персональных данных только работников оператора"
    elif len(counts) == 1:
        volume = f"обработка {counts.pop()} субъектов персональных данных"
    else:
        volume = "; ".join(f"{SHORT[k]} – {_count(cats[k])}" + ("" if not cats[k].get("others") else " субъектов персональных данных") for k in keys)
    calc = [f"Категория «{r['name']}» ({r['subjects']}): уровень {r['level']}, {r['ref']} Требований." for r in res["rows"]]
    if len(calc) > 1:
        calc.append(f"По наиболее строгому из выполненных условий установлен уровень {res['level']}.")
    d = _base(form, res["notes"], "приказ_1119", calc, [{"пункт": r["ref"], "текст": r["text"][0].upper() + r["text"][1:]} for r in res["requirements"]])
    d |= {"тип_угроз": str(form["тип_угроз"]), "категории": ", ".join(SHORT[k] for k in keys),
          "субъекты": "персональные данные " + ("работников оператора и субъектов, не являющихся работниками оператора" if emp and oth
                                               else "работников оператора" if emp else "субъектов, не являющихся работниками оператора"),
          "объем": volume, "уровень": str(res["level"])}
    return docx_fill.fill(TPL / "akt_1119.docx", _safe(d))


def build_117(form: dict, res: dict) -> tuple[bytes, list]:
    calc = [f"{ar.PROPS[k].capitalize()}: среднее {v['avg']:.2f}".replace(".", ",") + f", после округления {v['value']} — степень ущерба «{v['name']}»." for k, v in res["props"].items()]
    calc += [f"Уровень значимости УЗ {res['uz']}: {res['uz_ref']} приложения к Требованиям.",
             f"Масштаб {form['масштаб']}: система {ar.SCALE_TEXT[form['масштаб']]} (пункт 6).", f"Класс К{res['cls']}: таблица 2 пункта 7 для УЗ {res['uz']} и масштаба «{form['масштаб']}»."]
    if form.get("есть_пдн"):
        calc.append("В системе обрабатываются персональные данные: наряду с Требованиями применяется постановление Правительства Российской Федерации от 01.11.2012 № 1119 (пункт 5 Требований).")
    if form.get("зокии"):
        calc.append("Система является значимым объектом КИИ: защита обеспечивается также по актам, принятым на основании статьи 6 Федерального закона от 26.07.2017 № 187-ФЗ (пункт 6 Требований).")
    d = _base(form, res["notes"], "приказ_117", calc, [{"пункт": ref, "текст": t[0].upper() + t[1:]} for ref, t in ar.CONSEQ_117[res["cls"]]])
    d["шкала"] = ar.SCALE_NOTE
    d["эксперты"] = [{"подпись": f"Эксперт {i}", "к": str(e["k"]), "ц": str(e["c"]), "д": str(e["d"])} for i, e in enumerate(form["оценки"], 1)]
    for k, s in zip(ar.PROPS, "кцд"):
        d[f"среднее_{s}"], d[f"степень_{s}"] = str(res["props"][k]["value"]), res["props"][k]["name"]
    d |= {"тип_системы": form.get("тип_системы") or "", "масштаб": form["масштаб"], "уз": f"{ar.UZ_NAME[res['uz']]} (УЗ {res['uz']})" + (", установлен по пункту 4 приложения: обрабатывается информация с пометкой «для служебного пользования»" if form.get("дсп") else ""), "класс": f"К{res['cls']}"}
    return docx_fill.fill(TPL / "akt_117.docx", _safe(d))


EXAMPLE = {
    "город": "г. Москва", "год": 2026, "организация": "ГУП «Пример»", "система": "Учет обращений пассажиров (учебный пример)", "сокращение": "АС УОП",
    "утверждает_должность": "Заместитель директора по безопасности ГУП «Пример»", "утверждает_фио": "Образцов П.П.",
    "приказ_1119": "от 01.12.2026 № 15-УЧ", "приказ_117": "от 01.12.2026 № 16-УЧ",
    "комиссия": [{"роль": "Председатель", "должность": "заместитель директора по безопасности", "фио": "Образцов П.П."},
                 {"роль": "Заместитель председателя", "должность": "начальник отдела информационной безопасности", "фио": "Примеров И.И."},
                 {"роль": "Член комиссии", "должность": "начальник службы информационных технологий", "фио": "Условная А.А."},
                 {"роль": "Член комиссии", "должность": "начальник отдела по работе с обращениями", "фио": "Учебный С.С."},
                 {"роль": "Член комиссии", "должность": "главный специалист отдела информационной безопасности", "фио": "Тестова Е.Е."}],
    "тип_угроз": 3, "категории": {"other": {"employees": True, "others": 45000}},
    "оценки": [{"k": 5, "c": 3, "d": 2}, {"k": 6, "c": 4, "d": 3}, {"k": 4, "c": 2, "d": 2}, {"k": 5, "c": 3, "d": 3}, {"k": 4, "c": 3, "d": 1}],
    "тип_системы": SYSTEM_TYPES[0], "масштаб": "региональный", "дсп": False, "есть_пдн": True, "зокии": False, "класс_итки": None, "справка": True,
}
