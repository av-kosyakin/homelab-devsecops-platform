"""
manage_users.py — управление учётными записями ИИ-помощника из локальной
консоли администратора (п. 7.5.1 СТО–СМИБ–15).

Учётные записи создаются только здесь, а не через веб-интерфейс: доступ
к консоли сервера сам по себе является административным, а форма
«создать пользователя» в опубликованном веб-интерфейсе была бы точкой
захвата системы.

Примеры:
  python3 manage_users.py add ivanov --role admin
  python3 manage_users.py add petrov              # роль analyst
  python3 manage_users.py list
  python3 manage_users.py disable petrov          # отключить (уволился и т.п.)
  python3 manage_users.py enable petrov
  python3 manage_users.py unlock petrov           # снять блокировку после неудачных попыток
  python3 manage_users.py passwd petrov           # задать новый пароль
  python3 manage_users.py reset-totp petrov       # новый TOTP-секрет (потерян телефон)

Пароль запрашивается скрыто (getpass) и в истории команд не остаётся.
TOTP-секрет показывается один раз — передайте его владельцу учётной записи
лично; повторно его посмотреть нельзя, только перевыпустить (reset-totp).
"""
from __future__ import annotations

import argparse
import getpass
import sys

import auth


def _ask_password() -> str:
    while True:
        p1 = getpass.getpass("Пароль: ")
        reason = auth.validate_password_strength(p1)
        if reason:
            print(f"  ✗ {reason}")
            continue
        p2 = getpass.getpass("Повторите пароль: ")
        if p1 != p2:
            print("  ✗ пароли не совпадают")
            continue
        return p1


def _show_totp(username: str, secret: str) -> None:
    uri = auth.provisioning_uri(username, secret)
    print("\nTOTP-секрет (показывается один раз):")
    print(f"  {secret}")
    print(f"\nURI для приложения-аутентификатора:\n  {uri}\n")
    try:
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(uri)
        qr.make(fit=True)
        print("QR-код для сканирования (Google Authenticator, Яндекс Ключ и т.п.):")
        qr.print_ascii(invert=True)
    except ImportError:
        print("(библиотека qrcode не установлена — введите секрет в приложение вручную)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Управление учётными записями ИИ-помощника")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_add = sub.add_parser("add", help="создать учётную запись")
    p_add.add_argument("username")
    p_add.add_argument("--role", choices=auth.ROLES, default="analyst")
    sub.add_parser("list", help="список учётных записей")
    for name in ("disable", "enable", "unlock", "passwd", "reset-totp"):
        sub.add_parser(name).add_argument("username")
    args = ap.parse_args()

    if args.cmd == "add":
        ok, msg, secret = auth.create_user(args.username, _ask_password(), role=args.role)
        print(("✓ " if ok else "✗ ") + msg)
        if ok:
            _show_totp(args.username, secret)
        return 0 if ok else 1

    if args.cmd == "list":
        users = auth.list_users()
        if not users:
            print("Учётных записей нет.")
        for u in users:
            state = "отключена" if not u["active"] else ("заблокирована" if u["locked"] else "активна")
            print(f"  {u['username']:<20} {u['role']:<8} {state:<14} создана {u['created_at']}")
        return 0

    if args.cmd == "reset-totp":
        ok, msg, secret = auth.reset_totp(args.username)
        print(("✓ " if ok else "✗ ") + msg)
        if ok:
            _show_totp(args.username, secret)
        return 0 if ok else 1

    if args.cmd == "passwd":
        ok, msg = auth.set_password(args.username, _ask_password())
    elif args.cmd == "unlock":
        ok, msg = auth.unlock_user(args.username)
    else:
        ok, msg = auth.set_active(args.username, args.cmd == "enable")
    print(("✓ " if ok else "✗ ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
