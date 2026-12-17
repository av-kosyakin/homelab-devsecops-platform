"""
setup_qdrant_key.py — создаёт .env.qdrant с API-ключом сервера Qdrant
(права 600, вне git). Повторный запуск ключ не меняет; смена ключа —
с флагом --rotate (после неё перезапустите контейнер Qdrant).
"""
import argparse
import os
import secrets
import sys

from kb_store import ENV_PATH


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rotate", action="store_true", help="выпустить новый ключ")
    args = ap.parse_args()
    if ENV_PATH.exists() and not args.rotate:
        print(f"{ENV_PATH.name} уже существует — ключ не изменён (смена: --rotate).")
        return 0
    key = secrets.token_urlsafe(32)
    fd = os.open(ENV_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"QDRANT__SERVICE__API_KEY={key}\n")
    os.chmod(ENV_PATH, 0o600)
    print(f"✓ ключ записан в {ENV_PATH.name} (права 600). Запустите или перезапустите Qdrant:\n"
          "  docker compose -f qdrant/docker-compose.yml up -d")
    return 0


if __name__ == "__main__":
    sys.exit(main())
