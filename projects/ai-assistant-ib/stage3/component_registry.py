"""
component_registry.py — реестр моделей и компонентов ИИ по форме
Ф–СТО–СМИБ–15.3 (пп. 7.1.8, 7.3.7 СТО–СМИБ–15) и SBOM зависимостей Python.

Собирает сведения автоматически: модели — из реестра model_registry.json
(digest) и Ollama (лицензия); Ollama — версия и лицензия из Homebrew;
Qdrant — digest образа и лицензия из меток образа; прямые зависимости
Python — версия, лицензия и хеш из requirements.lock. Остальные
(транзитивные) зависимости — в SBOM (CycloneDX), если установлен
cyclonedx-bom в .venv-tools. Поле «Заключение об оценке доверия»
заполняется после оформления заключений по форме Ф–СТО–СМИБ–15.2.

    python3 component_registry.py --responsible "А. В. Косякин"
"""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

import integrity
import query as q

BASE = pathlib.Path(__file__).parent
OUT_JSON = BASE / "component_registry.json"
OUT_MD = BASE / "component_registry.md"
IS_NAME = "ИИ-помощник по документам ИБ (прототип АРМ квалификации событий ИБ)"
QDRANT_IMAGE = "qdrant/qdrant:v1.20.0"


def sh(*cmd) -> str:
    try:
        return subprocess.run(list(cmd), capture_output=True, text=True, timeout=60).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def model_license(name: str) -> str:
    text = sh("ollama", "show", name, "--license")
    lines = [l.strip() for l in text.splitlines() if l.strip()][:2]
    if not lines:
        return "уточнить"
    # «Apache License» + «Version 2.0, January 2004» → «Apache License Version 2.0»
    head = lines[0] + (" " + lines[1].split(",")[0] if len(lines) > 1 and lines[1].lower().startswith("version") else "")
    return head[:80]


def lock_hashes() -> dict:
    lock = BASE / "requirements.lock"
    if not lock.exists():
        return {}
    res, cur = {}, None
    for line in lock.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s\\]+)", line)
        if m:
            cur = m.group(1).lower().replace("_", "-")
            res[cur] = []
        h = re.search(r"--hash=(sha256:[0-9a-f]+)", line)
        if h and cur:
            res[cur].append(h.group(1))
    return res


def py_license(dist) -> str:
    meta = dist.metadata
    lic = meta.get("License-Expression") or ""
    if not lic:
        raw = (meta.get("License") or "").strip()
        lic = raw.splitlines()[0][:60] if raw and len(raw) < 200 else ""
    if not lic:
        cls = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or [] if c.startswith("License ::")]
        lic = ", ".join(cls)
    return lic or "уточнить"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--responsible", required=True)
    args = ap.parse_args()
    today = time.strftime("%Y-%m-%d")
    reg = integrity.load_registry()
    rows = []

    # Заключения об оценке доверия (Ф–СТО–СМИБ–15.2) — номер/дата и вывод по каждому компоненту.
    tc_path = BASE / "trust_conclusions.json"
    trust = json.loads(tc_path.read_text(encoding="utf-8")) if tc_path.exists() else {}

    def add(name, kind, version, source, license_, hash_, interfaces, since=today):
        rows.append({"name": name, "type": kind, "version": version, "source": source, "license": license_,
                     "is": IS_NAME, "hash": hash_, "interfaces": interfaces,
                     "trust_conclusion": trust.get(name, "не оформлено (Ф–СТО–СМИБ–15.2)"),
                     "responsible": args.responsible, "included": since})

    # Модели, допущенные по п. 7.3.8 (admit_model.py): источник — официальный
    # репозиторий правообладателя, хеш — SHA-256 файла весов, сверенный с ним.
    try:
        import admit_model
        admitted = json.loads(admit_model.MANIFEST.read_text(encoding="utf-8")).get("models", {})
    except Exception:
        admitted = {}
    for name in (q.CHAT_MODEL, q.EMBED_MODEL):
        e = reg.get("models", {}).get(name, {})
        a = admitted.get(name)
        if a:
            source = (f"официальный репозиторий правообладателя huggingface.co/{a['repo']} "
                      f"(ревизия {a['revision'][:12]}) → внутреннее хранилище моделей")
            hash_ = (f"веса {a['file']}: sha256:{a['sha256']} (сверено с правообладателем); "
                     f"манифест Ollama: sha256:{e.get('expected_digest', '—')}")
            version, license_ = f"{a['model']} {a['file'].rsplit('-', 1)[-1].replace('.gguf', '')}", a["license"]
        else:
            source = "каталог моделей Ollama (ollama pull) — распространитель"
            hash_ = "sha256:" + e.get("expected_digest", "—") + " (digest распространителя)"
            version, license_ = (name.split(":")[1] if ":" in name else "latest"), model_license(name)
        add(name, "модель ИИ (генерация)" if name == q.CHAT_MODEL else "модель ИИ (эмбеддинги)",
            version, source, license_, hash_,
            "Ollama REST API, только localhost:11434", e.get("registered_at", today)[:10])

    ver = re.search(r"(\d+\.\d+\.\d+)", sh("ollama", "--version"))
    brew = sh("brew", "info", "--json=v2", "ollama")
    try:
        lic = json.loads(brew)["formulae"][0].get("license") or "уточнить"
    except (ValueError, KeyError, IndexError):
        lic = "уточнить"
    obin = shutil.which("ollama")
    add("Ollama", "среда исполнения моделей ИИ", ver.group(1) if ver else "уточнить", "Homebrew (formula ollama)",
        lic, integrity.hash_file(pathlib.Path(obin).resolve()) if obin else "—",
        "REST API localhost:11434 (без аутентификации — компенсируется доступом только с хоста)")

    digest = sh("docker", "image", "inspect", QDRANT_IMAGE, "--format", "{{index .RepoDigests 0}}")
    labels = sh("docker", "image", "inspect", QDRANT_IMAGE, "--format", "{{json .Config.Labels}}")
    try:
        qlic = (json.loads(labels) or {}).get("org.opencontainers.image.licenses")
    except ValueError:
        qlic = None
    qlic = qlic or "Apache-2.0 (по репозиторию github.com/qdrant/qdrant; в метках образа не указана)"
    add("Qdrant", "векторное хранилище (база знаний RAG)", QDRANT_IMAGE.split(":")[1], "Docker Hub (qdrant/qdrant)",
        qlic, digest.split("@")[-1] if "@" in digest else "—", "REST API 127.0.0.1:6333, API-ключ")

    hashes = lock_hashes()
    direct = [re.split(r"[<>=\[ ]", l.strip())[0] for l in (BASE / "requirements.txt").read_text().splitlines()
              if l.strip() and not l.startswith("#")]
    for name in direct:
        try:
            dist = md.distribution(name)
        except md.PackageNotFoundError:
            continue
        key = dist.metadata["Name"].lower().replace("_", "-")
        h = hashes.get(key, [])
        add(dist.metadata["Name"], "библиотека Python (прямая зависимость)", dist.version, "PyPI",
            py_license(dist), h[0] + (f" (+{len(h) - 1})" if len(h) > 1 else "") if h else "нет lock-файла", "—")

    sbom_note = "SBOM не сформирован (нет cyclonedx-bom в .venv-tools)"
    cdx = BASE / ".venv-tools" / "bin" / "cyclonedx-py"
    if cdx.exists():
        sbom = BASE / "supply_chain" / "sbom.cdx.json"
        sbom.parent.mkdir(exist_ok=True)
        subprocess.run([str(cdx), "environment", "--of", "JSON", "-o", str(sbom), sys.executable],
                       capture_output=True, text=True)
        if sbom.exists():
            n = len(json.loads(sbom.read_text(encoding="utf-8")).get("components", []))
            sbom_note = f"SBOM: supply_chain/sbom.cdx.json (CycloneDX), компонентов: {n}"

    OUT_JSON.write_text(json.dumps({"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"), "sbom": sbom_note,
                                    "components": rows}, ensure_ascii=False, indent=2), encoding="utf-8")
    head = ["№", "Наименование", "Тип", "Версия", "Источник", "Лицензия", "ИС", "Контрольная сумма",
            "Агенты, плагины, интерфейсы", "Заключение об оценке доверия", "Ответственный", "Дата включения"]
    lines = ["# Реестр моделей и компонентов ИИ (форма Ф–СТО–СМИБ–15.3)", "",
             f"Сформирован {time.strftime('%Y-%m-%d %H:%M')}. {sbom_note}.", "",
             "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for i, r in enumerate(rows, 1):
        cells = [str(i), r["name"], r["type"], r["version"], r["source"], r["license"], r["is"],
                 f"`{r['hash'][:23]}…`" if len(r["hash"]) > 24 else r["hash"], r["interfaces"],
                 r["trust_conclusion"], r["responsible"], r["included"]]
        lines.append("| " + " | ".join(c.replace("|", "/") for c in cells) + " |")
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"✓ компонентов: {len(rows)}; {sbom_note}\n  {OUT_MD.name}, {OUT_JSON.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
