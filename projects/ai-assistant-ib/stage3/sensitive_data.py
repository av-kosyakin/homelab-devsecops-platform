"""
sensitive_data.py — выявление персональных данных (ПДн), сведений
ограниченного доступа (ИОД) и секретов во входных и выходных данных
системы ИИ (п. 7.5.3 СТО–СМИБ–15; ЭД, раздел 2.2 — запрет ввода ИОД и ПДн
в текущем контуре).

Принципы:
- идентификаторы с контрольной суммой (СНИЛС, ИНН, номер карты) проверяются
  алгоритмом, а не только по виду — так нормативные тексты с длинными
  номерами не дают ложных срабатываний;
- признаки, похожие на обычный текст закона (ФИО с инициалами, публичные
  адреса), требуют контекста или дают только пометку (MEDIUM);
- в журнал и в выдержки находок значения не попадают — только вид данных.

Политика текущего контура (общедоступная информация): вход с находкой
HIGH блокируется, ответ модели и найденные фрагменты маскируются.
"""
import re
from dataclasses import dataclass
from typing import List

import person_names

HIGH, MEDIUM = "high", "medium"


@dataclass
class Hit:
    kind: str       # машинное имя, попадает в журнал
    label: str      # для пользователя: «номер телефона»
    category: str   # pdn | iod | secret
    severity: str
    start: int
    end: int


# ---------- проверки контрольных сумм ----------

def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def snils_ok(s: str) -> bool:
    d = _digits(s)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    num, ctrl = d[:9], int(d[9:])
    if int(num) <= 1001998:          # контроль выполняется для номеров больше 001-001-998
        return False
    total = sum(int(c) * (9 - i) for i, c in enumerate(num))
    while total > 101:
        total %= 101
    return (0 if total in (100, 101) else total) == ctrl


def inn12_ok(s: str) -> bool:
    d = [int(c) for c in _digits(s)]
    if len(d) != 12 or len(set(d)) == 1:
        return False
    w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
    c1 = sum(a * b for a, b in zip(w1, d)) % 11 % 10
    c2 = sum(a * b for a, b in zip(w2, d)) % 11 % 10
    return d[10] == c1 and d[11] == c2


def luhn_ok(s: str) -> bool:
    d = [int(c) for c in _digits(s)]
    if not 13 <= len(d) <= 19 or len(set(d)) == 1:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            n -= 9 if n > 9 else 0
        total += n
    return total % 10 == 0


_RFC1918_RANGES = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}  # диапазоны из учебников — не ИОД


def _ipv4_private(s: str) -> bool:
    if s in _RFC1918_RANGES:
        return False
    try:
        o = [int(x) for x in s.split("/")[0].split(".")]
    except ValueError:
        return False
    if len(o) != 4 or any(x > 255 for x in o):
        return False
    return o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)


# ---------- шаблоны ----------
_NB = r"(?<![\w.\-/])"     # слева не продолжение числа/слова/номера пункта
_NA = r"(?![\w\-/]|\.\d)"   # справа тоже

PATTERNS = [
    # kind, label, category, severity, regex, validator, scopes
    ("email", "адрес электронной почты", "pdn", HIGH,
     r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})*\.[A-Za-zА-Яа-я]{2,24}\b", None, "io"),
    ("phone_ru", "номер телефона", "pdn", HIGH,
     _NB + r"(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}" + _NA, None, "io"),
    ("snils", "СНИЛС", "pdn", HIGH,
     _NB + r"\d{3}[\- ]?\d{3}[\- ]?\d{3}[\- ]?\d{2}" + _NA, snils_ok, "io"),
    ("inn_person", "ИНН физического лица", "pdn", HIGH,
     _NB + r"\d{12}" + _NA, inn12_ok, "io"),
    ("bank_card", "номер банковской карты", "pdn", HIGH,
     _NB + r"\d{4}(?:[ \-]?\d{4}){2}[ \-]?\d{1,7}" + _NA, luhn_ok, "io"),
    ("passport_ru", "паспортные данные", "pdn", HIGH,
     r"(?i:паспорт)\w*\D{0,40}?" + _NB + r"\d{2}\s?\d{2}\s?№?\s?\d{6}" + _NA
     + r"|(?i:серия)\s*\d{2}\s?\d{2}\s*(?:№|(?i:номер))\s*\d{6}", None, "io"),
    ("oms_policy", "полис ОМС", "pdn", HIGH,
     r"(?i)полис\w*\D{0,30}?" + _NB + r"\d{16}" + _NA, None, "io"),
    ("birth_date", "дата рождения", "pdn", HIGH,
     r"(?i)(?:дата\s+рождения|родил(?:ся|ась)|д\.\s?р\.)\D{0,15}\d{1,2}[./\-]\d{1,2}[./\-]\d{2,4}", None, "io"),
    ("home_address", "адрес места жительства", "pdn", HIGH,
     r"(?i)(?:ул\.|улица|пр-т|проспект|пер\.|переулок|ш\.|шоссе|бульвар|б-р)\s*[А-ЯЁA-Z][\w\-]*(?:\s+[\w\-]+){0,3}?,?\s*"
     r"(?:д\.|дом)\s*\d+\w?(?:[,\s]*(?:к\.|корп\.?|стр\.)\s*\d+)?[,\s]*(?:кв\.|квартира)\s*\d+", None, "io"),
    # ФИО во всех падежах, с инициалами и без отчества — person_names.py (правила ниже, в NAME_KINDS)
    # --- ИОД: грифы, инфраструктура ---
    ("restricted_mark", "гриф ограничения доступа", "iod", HIGH,
     r"ДЛЯ СЛУЖЕБНОГО ПОЛЬЗОВАНИЯ|КОММЕРЧЕСКАЯ ТАЙНА|СТРОГО КОНФИДЕНЦИАЛЬНО|(?<![А-ЯЁ])ДСП(?![А-ЯЁ])|(?i:экз)\.\s*№\s*\d+", None, "io"),
    ("private_ip", "внутренний IP-адрес", "iod", HIGH,
     r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])", _ipv4_private, "i"),
    ("mac_address", "MAC-адрес", "iod", HIGH,
     r"\b[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}\b", None, "i"),
    ("internal_host", "внутреннее имя узла", "iod", MEDIUM,
     r"\b[\w\-]+(?:\.[\w\-]+)*\.(?:local|corp|lan|intra|internal)\b", None, "i"),
    # --- секреты ---
    ("private_key", "закрытый ключ", "secret", HIGH, r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----", None, "io"),
    ("password", "пароль", "secret", HIGH,
     r"(?i)\b(?:пароль|password|passwd|pwd)\s*[:=]\s*\S{4,}", None, "io"),
    ("api_token", "ключ доступа (токен)", "secret", HIGH,
     r"\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,}|"
     r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})", None, "io"),
]
# Имена проверяются только во входе и в журнале: в ответах и фрагментах должностные лица из текстов законов не маскируются
NAME_KINDS = {"full_name": "фамилия, имя и отчество", "name_surname": "имя и фамилия", "name_initials": "фамилия с инициалами"}
_COMPILED = [(k, l, c, s, re.compile(rx), v, sc) for k, l, c, s, rx, v, sc in PATTERNS]


_POINT_BEFORE = re.compile(r"(?i)(?:\bп\.|\bпп\.|пункт\w*|раздел\w*|подпункт\w*|\bст\.|глав\w*)\s*$")


def find(text: str, scope: str = "i") -> List[Hit]:
    """scope: «i» — вход пользователя (все признаки), «o» — ответ модели и
    фрагменты базы знаний (только надёжные идентификаторы и секреты: имена
    должностных лиц в подписях законов не маскируются)."""
    text = text or ""
    hits: List[Hit] = []
    for kind, label, cat, sev, rx, validator, scopes in _COMPILED:
        if scope not in scopes:
            continue
        for m in rx.finditer(text):
            if validator and not validator(m.group(0)):
                continue
            # «п. 10.1.2.3», «пункт 192.168.1.1» — номер пункта, а не адрес
            if kind == "private_ip" and _POINT_BEFORE.search(text[max(0, m.start() - 16):m.start()]):
                continue
            if any(h.start <= m.start() < h.end for h in hits):
                continue
            hits.append(Hit(kind, label, cat, sev, m.start(), m.end()))
    if scope == "i":
        for kind, a, b in person_names.find_names(text):
            if not any(h.start < b and a < h.end for h in hits):
                hits.append(Hit(kind, NAME_KINDS[kind], "pdn", HIGH, a, b))
    return sorted(hits, key=lambda h: h.start)


def redact(text: str, hits: List[Hit]) -> str:
    """Заменяет найденные значения на «[скрыто: вид]»."""
    out, pos = [], 0
    for h in sorted(hits, key=lambda h: h.start):
        if h.start < pos:
            continue
        out.append(text[pos:h.start])
        out.append(f"[скрыто: {h.label}]")
        pos = h.end
    out.append(text[pos:])
    return "".join(out)


def summary(hits: List[Hit]) -> List[str]:
    return sorted({h.kind for h in hits})
