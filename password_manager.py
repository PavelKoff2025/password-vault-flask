import argparse
import getpass
import hashlib
import os
import secrets
import sqlite3
import string
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


DB_PATH = Path("passwords.db")
KEY_PATH = Path(".key")


def get_connection() -> sqlite3.Connection:
    """Create and return SQLite connection."""
    return sqlite3.connect(DB_PATH)


def initialize_db() -> None:
    """Create required database tables if they do not exist."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT UNIQUE NOT NULL,
                login TEXT NOT NULL,
                password_encrypted TEXT NOT NULL
            )
            """
        )
        conn.commit()


def sha256_hash(value: str) -> str:
    """Return SHA-256 hash hex digest of input string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_stored_master_hash() -> str | None:
    """Read stored master password hash from settings table."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key = 'master_password_hash'")
        row = cursor.fetchone()
        return row[0] if row else None


def save_master_hash(password_hash: str) -> None:
    """Persist master password hash in settings table."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO settings (key, value)
            VALUES ('master_password_hash', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (password_hash,),
        )
        conn.commit()


def setup_or_verify_master_password() -> bool:
    """Handle first-run master password setup and subsequent verification."""
    stored_hash = get_stored_master_hash()

    if stored_hash is None:
        print("Первый запуск. Создайте мастер-пароль.")
        while True:
            first = getpass.getpass("Новый мастер-пароль: ")
            second = getpass.getpass("Повторите мастер-пароль: ")
            if not first:
                print("Пароль не может быть пустым.")
                continue
            if first != second:
                print("Пароли не совпадают. Попробуйте снова.")
                continue
            save_master_hash(sha256_hash(first))
            print("Мастер-пароль сохранен.")
            return True

    attempt = getpass.getpass("Введите мастер-пароль: ")
    if sha256_hash(attempt) != stored_hash:
        print("Неверный мастер-пароль.")
        return False
    return True


def load_or_create_key() -> bytes:
    """Load Fernet key from .key file or create it on first run."""
    if KEY_PATH.exists():
        return KEY_PATH.read_bytes()

    key = Fernet.generate_key()
    KEY_PATH.write_bytes(key)
    try:
        os.chmod(KEY_PATH, 0o600)
    except PermissionError:
        # chmod may fail on some systems; key is still written.
        pass
    return key


def get_cipher() -> Fernet:
    """Return Fernet instance initialized with local key."""
    key = load_or_create_key()
    return Fernet(key)


def encrypt_password(plain_password: str, cipher: Fernet) -> str:
    """Encrypt plain password and return token as UTF-8 string."""
    token = cipher.encrypt(plain_password.encode("utf-8"))
    return token.decode("utf-8")


def decrypt_password(encrypted_password: str, cipher: Fernet) -> str:
    """Decrypt encrypted token and return plain password."""
    plain = cipher.decrypt(encrypted_password.encode("utf-8"))
    return plain.decode("utf-8")


def add_entry(title: str, login: str, plain_password: str, cipher: Fernet) -> None:
    """Add or update password entry."""
    encrypted = encrypt_password(plain_password, cipher)
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO entries (title, login, password_encrypted)
            VALUES (?, ?, ?)
            ON CONFLICT(title) DO UPDATE SET
                login = excluded.login,
                password_encrypted = excluded.password_encrypted
            """,
            (title, login, encrypted),
        )
        conn.commit()
    print(f"Запись '{title}' сохранена.")


def get_entry_password(title: str, cipher: Fernet) -> None:
    """Fetch and print decrypted password by title."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT login, password_encrypted FROM entries WHERE title = ?",
            (title,),
        )
        row = cursor.fetchone()

    if not row:
        print(f"Запись '{title}' не найдена.")
        return

    login, encrypted = row
    try:
        password = decrypt_password(encrypted, cipher)
    except InvalidToken:
        print("Ошибка расшифровки. Проверьте корректность файла .key.")
        return

    print(f"Название: {title}")
    print(f"Логин: {login}")
    print(f"Пароль: {password}")


def list_entries() -> None:
    """Print all saved entries (title and login)."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT title, login FROM entries ORDER BY title COLLATE NOCASE")
        rows = cursor.fetchall()

    if not rows:
        print("Список пуст.")
        return

    print("Сохраненные записи:")
    for title, login in rows:
        print(f"- {title}: {login}")


def delete_entry(title: str) -> None:
    """Delete entry by title."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM entries WHERE title = ?", (title,))
        deleted = cursor.rowcount
        conn.commit()

    if deleted:
        print(f"Запись '{title}' удалена.")
    else:
        print(f"Запись '{title}' не найдена.")


def generate_new_password(length: int = 16) -> str:
    """Generate a cryptographically secure password."""
    if length < 8:
        raise ValueError("Длина пароля должна быть не менее 8 символов.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?/|"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def build_parser() -> argparse.ArgumentParser:
    """Create and configure CLI parser."""
    parser = argparse.ArgumentParser(
        description="CLI-менеджер паролей на SQLite3 + Fernet."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    parser_add = subparsers.add_parser("add", help="Добавить новую запись")
    parser_add.add_argument("title", help="Название сервиса (например, Google)")
    parser_add.add_argument("login", help="Логин")
    parser_add.add_argument(
        "--password",
        dest="password",
        help="Пароль. Если не указан, будет запрошен интерактивно",
    )

    parser_get = subparsers.add_parser("get", help="Получить пароль по названию")
    parser_get.add_argument("title", help="Название сервиса")

    subparsers.add_parser("list", help="Показать список всех записей")

    parser_delete = subparsers.add_parser("delete", help="Удалить запись по названию")
    parser_delete.add_argument("title", help="Название сервиса")

    parser_new = subparsers.add_parser("new", help="Создать новый пароль")
    parser_new.add_argument(
        "--length",
        type=int,
        default=16,
        help="Длина генерируемого пароля (по умолчанию: 16)",
    )

    return parser


def main() -> None:
    initialize_db()
    parser = build_parser()
    args = parser.parse_args()

    if not setup_or_verify_master_password():
        sys.exit(1)

    cipher = get_cipher()

    if args.command == "add":
        password = args.password or getpass.getpass("Пароль для сохранения: ")
        if not password:
            print("Пароль не может быть пустым.")
            sys.exit(1)
        add_entry(args.title, args.login, password, cipher)
    elif args.command == "get":
        get_entry_password(args.title, cipher)
    elif args.command == "list":
        list_entries()
    elif args.command == "delete":
        delete_entry(args.title)
    elif args.command == "new":
        try:
            generated = generate_new_password(args.length)
        except ValueError as exc:
            print(str(exc))
            sys.exit(1)
        print(generated)


if __name__ == "__main__":
    main()
