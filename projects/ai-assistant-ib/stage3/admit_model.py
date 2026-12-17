"""
admit_model.py — допуск модели ИИ с открытыми весами по п. 7.3.8 СТО–СМИБ–15
(ред. от 13.12.2026): получение из официального репозитория правообладателя,
сверка контрольной суммы с опубликованной правообладателем, антивирусная
проверка, размещение во внутреннем хранилище моделей и импорт в Ollama из
локального файла (без ollama pull из каталога Ollama).

Запускается вручную на хосте системы (нужен доступ к huggingface.co и к Ollama).

    python3 admit_model.py compare qwen3:8b            # совпадает ли уже установленная сборка с файлом правообладателя
    python3 admit_model.py fetch  qwen3-8b-official:q4_k_m   # скачать в хранилище, сверить SHA-256
    python3 admit_model.py scan   qwen3-8b-official:q4_k_m   # ClamAV
    python3 admit_model.py install qwen3-8b-official:q4_k_m  # Modelfile + ollama create из локального файла
    python3 admit_model.py status

Ожидаемые значения (ревизия, размер, SHA-256) взяты со страницы правообладателя
и записаны в CANDIDATES — это и есть эталон подлинности (п. 7.7.4): файл
принимается, только если его SHA-256 совпадает с опубликованным правообладателем.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

import requests

STORE = Path(os.environ.get("AI_MODEL_STORE", Path.home() / "ai-model-store"))
MANIFEST = STORE / "manifest.json"
MODELFILES = Path(__file__).resolve().parent / "modelfiles"

CANDIDATES = {
    "qwen3-8b-official:q4_k_m": {
        "model": "Qwen3-8B",
        "rightsholder": "Qwen Team (Alibaba Cloud)",
        "repo": "Qwen/Qwen3-8B-GGUF",
        "revision": "7c41481f57cb95916b40956ab2f0b139b296d974",
        "file": "Qwen3-8B-Q4_K_M.gguf",
        "size": 5027783488,
        "sha256": "d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785",
        "license": "Apache-2.0",
        "quantization": "Q4_K_M, выполнено правообладателем",
        "source_note": "https://huggingface.co/api/models/Qwen/Qwen3-8B-GGUF/tree/main (lfs.oid), сведения от 13.12.2026",
        # Шаблон диалога, рендерер/парсер рассуждений и параметры берутся из
        # установленной сборки каталога Ollama: это конфигурация, а не веса.
        # Текст фиксируется в modelfiles/ и попадает под контроль целостности.
        "template_from": "qwen3:8b",
    },
}


def sha256_file(path: Path, chunk=8 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def load_manifest() -> dict:
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text(encoding="utf-8"))
    return {"models": {}}


def save_manifest(m: dict) -> None:
    STORE.mkdir(parents=True, exist_ok=True)
    if MANIFEST.exists():
        MANIFEST.chmod(0o644)
    MANIFEST.write_text(json.dumps(m, ensure_ascii=False, indent=2), encoding="utf-8")
    MANIFEST.chmod(0o444)


def target_path(c: dict) -> Path:
    return STORE / c["repo"].replace("/", "__") / c["revision"] / c["file"]


def ollama_modelfile(name: str) -> str:
    r = subprocess.run(["ollama", "show", name, "--modelfile"], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"ollama show {name}: {r.stderr.strip()}")
    return r.stdout


def from_blob_sha(modelfile: str):
    m = re.search(r"^FROM\s+\S*sha256[-:]([0-9a-f]{64})", modelfile, re.M)
    return m.group(1) if m else None


def cmd_compare(args) -> int:
    c = CANDIDATES["qwen3-8b-official:q4_k_m"]
    mf = ollama_modelfile(args.name)
    blob = from_blob_sha(mf)
    print(f"Файл весов «{args.name}» в Ollama: sha256 {blob}")
    print(f"{c['file']} у правообладателя:    sha256 {c['sha256']}")
    if blob == c["sha256"]:
        print("✓ Совпадает побайтно: в каталоге Ollama опубликован тот же файл, что у правообладателя.\n"
              "  Подлинность весов подтверждена сверкой, но источник получения — по-прежнему распространитель:\n"
              "  для п. 7.3.8 файл всё равно получаем из официального репозитория (fetch).")
    else:
        print("✗ Не совпадает: сборка каталога Ollama отличается от файла правообладателя "
              "(другое квантование или другая ревизия).")
    return 0


def cmd_fetch(args) -> int:
    c = CANDIDATES[args.name]
    dst = target_path(c)
    if dst.exists():
        print(f"Уже в хранилище: {dst}. Проверяю контрольную сумму…")
        ok = sha256_file(dst) == c["sha256"]
        print("✓ совпадает" if ok else "✗ НЕ совпадает — файл в хранилище изменён")
        return 0 if ok else 2
    dst.parent.mkdir(parents=True, exist_ok=True)
    part = dst.with_suffix(dst.suffix + ".part")
    url = f"https://huggingface.co/{c['repo']}/resolve/{c['revision']}/{c['file']}"
    have = part.stat().st_size if part.exists() else 0
    print(f"Источник: {url}\nКуда:     {dst}\nОжидается: {c['size']} байт, sha256 {c['sha256']}")
    headers = {"Range": f"bytes={have}-"} if have else {}
    with requests.get(url, headers=headers, stream=True, timeout=60, allow_redirects=True) as r:
        if have and r.status_code != 206:
            print("Сервер не поддержал докачку — загрузка заново."); have = 0
            part.unlink(missing_ok=True)
        r.raise_for_status()
        t0, done = time.time(), have
        with open(part, "ab") as f:
            for chunk in r.iter_content(chunk_size=8 << 20):
                f.write(chunk)
                done += len(chunk)
                el = max(time.time() - t0, 1e-3)
                print(f"\r  {done / 1e9:5.2f} / {c['size'] / 1e9:.2f} ГБ  {(done - have) / el / 1e6:6.1f} МБ/с", end="", flush=True)
    print()
    size = part.stat().st_size
    if size != c["size"]:
        print(f"✗ Размер {size} ≠ {c['size']}. Повторите fetch — загрузка продолжится."); return 2
    print("Считаю SHA-256…")
    got = sha256_file(part)
    if got != c["sha256"]:
        bad = part.with_suffix(".rejected")
        part.rename(bad)
        print(f"✗ SHA-256 не совпадает с опубликованным правообладателем:\n  получено {got}\n  ожидалось {c['sha256']}\n"
              f"Файл отклонён и отложен: {bad}. В Ollama не импортировать."); return 2
    part.rename(dst)
    dst.chmod(0o444)
    for d in (dst.parent, dst.parent.parent):
        d.chmod(0o555)
    m = load_manifest()
    m["models"][args.name] = {**{k: c[k] for k in ("model", "rightsholder", "repo", "revision", "file", "size", "sha256", "license", "quantization", "source_note")},
                              "path": str(dst), "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                              "sha256_verified": True, "fetched_by": os.environ.get("USER", "")}
    save_manifest(m)
    print(f"✓ SHA-256 совпадает с опубликованным правообладателем. Файл в хранилище только для чтения: {dst}")
    return 0


def cmd_scan(args) -> int:
    c = CANDIDATES[args.name]
    dst = target_path(c)
    exe = shutil.which("clamscan")
    if not exe:
        print("clamscan не найден (brew install clamav; freshclam)."); return 1
    r = subprocess.run([exe, "--no-summary", "--max-filesize=8000M", "--max-scansize=8000M", str(dst)], capture_output=True, text=True)
    infected = r.returncode == 1
    ver = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout.strip()
    m = load_manifest()
    m["models"].setdefault(args.name, {})["clamav"] = {"result": "infected" if infected else ("ok" if r.returncode == 0 else f"error {r.returncode}"),
                                                       "engine": ver, "at": time.strftime("%Y-%m-%dT%H:%M:%S"), "output": r.stdout.strip()[-500:]}
    save_manifest(m)
    print(r.stdout.strip() or r.stderr.strip())
    print("✗ ЗАРАЖЁН — не импортировать" if infected else ("✓ ClamAV: угроз не найдено" if r.returncode == 0 else f"⚠ ошибка проверки ({r.returncode})"))
    return 0 if r.returncode == 0 else 2


def cmd_install(args) -> int:
    c = CANDIDATES[args.name]
    m = load_manifest().get("models", {}).get(args.name, {})
    dst = target_path(c)
    if not m.get("sha256_verified") or not dst.exists():
        print("Сначала fetch."); return 1
    if (m.get("clamav") or {}).get("result") != "ok":
        print("Сначала scan (результат ok)."); return 1
    print("Повторная сверка SHA-256 файла в хранилище…")
    if sha256_file(dst) != c["sha256"]:
        print("✗ Файл в хранилище изменён — импорт запрещён."); return 2
    # Конфигурация (шаблон диалога, рендерер/парсер рассуждений, параметры) —
    # из установленной сборки; строки FROM и комментарии отбрасываются.
    src = ollama_modelfile(c["template_from"])
    keep, in_block = [], False
    for line in src.splitlines():
        if not in_block and (line.startswith("#") or line.startswith("FROM ")):
            continue
        if line.count('"""') % 2 == 1:
            in_block = not in_block
        keep.append(line)
    MODELFILES.mkdir(exist_ok=True)
    mf_path = MODELFILES / (args.name.replace(":", "_") + ".Modelfile")
    header = (f"# Допуск по п. 7.3.8: {c['repo']}@{c['revision']} / {c['file']}\n"
              f"# sha256 {c['sha256']} (сверено с правообладателем)\n"
              f"# Шаблон и параметры — из сборки {c['template_from']} каталога Ollama (конфигурация, не веса)\n")
    mf_path.write_text(header + f"FROM {dst}\n" + "\n".join(keep).strip() + "\n", encoding="utf-8")
    print(f"Modelfile: {mf_path}")
    r = subprocess.run(["ollama", "create", args.name, "-f", str(mf_path)])
    if r.returncode != 0:
        return r.returncode
    blob = from_blob_sha(ollama_modelfile(args.name))
    ok = blob == c["sha256"]
    print(f"Веса в Ollama: sha256 {blob} — {'✓ совпадает с файлом правообладателя' if ok else '✗ НЕ совпадает'}")
    mm = load_manifest()
    mm["models"][args.name]["installed"] = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "modelfile": str(mf_path),
                                            "modelfile_sha256": sha256_file(mf_path), "ollama_blob_sha256": blob, "blob_matches": ok}
    save_manifest(mm)
    if ok:
        print("\nДальше: сравнить с текущей моделью на тех же вопросах —\n"
              f"  python3 bench_chat.py --questions 1 --think default --models qwen3:8b,{args.name}")
    return 0 if ok else 2


def cmd_status(args) -> int:
    print(f"Хранилище: {STORE}")
    print(json.dumps(load_manifest(), ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("compare", cmd_compare), ("fetch", cmd_fetch), ("scan", cmd_scan), ("install", cmd_install), ("status", cmd_status)):
        sp = sub.add_parser(name)
        if name == "compare":
            sp.add_argument("name", nargs="?", default="qwen3:8b")
        elif name != "status":
            sp.add_argument("name", choices=list(CANDIDATES))
        sp.set_defaults(fn=fn)
    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
