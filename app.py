import os
from functools import wraps

from cryptography.fernet import InvalidToken
from flask import Flask, flash, redirect, render_template, request, session, url_for

from password_manager import (
    add_entry,
    decrypt_password,
    generate_new_password,
    get_cipher,
    get_connection,
    get_stored_master_hash,
    initialize_db,
    save_master_hash,
    sha256_hash,
)


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", os.urandom(32))


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped


@app.before_request
def prepare_storage():
    initialize_db()


def is_master_password_set() -> bool:
    return get_stored_master_hash() is not None


def verify_master_password(raw_password: str) -> bool:
    stored_hash = get_stored_master_hash()
    if stored_hash is None:
        return False
    return sha256_hash(raw_password) == stored_hash


@app.route("/setup", methods=["GET", "POST"])
def setup():
    if is_master_password_set():
        return redirect(url_for("login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not password:
            flash("Пароль не может быть пустым.", "error")
        elif password != confirm:
            flash("Пароли не совпадают.", "error")
        else:
            save_master_hash(sha256_hash(password))
            flash("Мастер-пароль создан. Теперь войдите.", "success")
            return redirect(url_for("login"))

    return render_template("setup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if not is_master_password_set():
        return redirect(url_for("setup"))

    if session.get("authenticated"):
        return redirect(url_for("index"))

    if request.method == "POST":
        password = request.form.get("password", "")
        if verify_master_password(password):
            session["authenticated"] = True
            flash("Вход выполнен.", "success")
            return redirect(url_for("index"))
        flash("Неверный мастер-пароль.", "error")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("Вы вышли из приложения.", "success")
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def index():
    cipher = get_cipher()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "add":
            title = request.form.get("title", "").strip()
            login_value = request.form.get("login", "").strip()
            password_value = request.form.get("password", "")
            if not title or not login_value or not password_value:
                flash("Для добавления заполните название, логин и пароль.", "error")
            else:
                add_entry(title, login_value, password_value, cipher)
                flash(f"Запись '{title}' сохранена.", "success")

        elif action == "delete":
            title = request.form.get("title", "").strip()
            if not title:
                flash("Укажите название для удаления.", "error")
            else:
                with get_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute("DELETE FROM entries WHERE title = ?", (title,))
                    deleted = cursor.rowcount
                    conn.commit()
                if deleted:
                    flash(f"Запись '{title}' удалена.", "success")
                else:
                    flash(f"Запись '{title}' не найдена.", "error")

        elif action == "generate":
            try:
                length = int(request.form.get("length", "16"))
                generated = generate_new_password(length)
                flash(f"Сгенерированный пароль: {generated}", "success")
            except ValueError as exc:
                flash(str(exc), "error")

        return redirect(url_for("index"))

    query_title = request.args.get("title", "").strip()
    selected_entry = None
    if query_title:
        with get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT title, login, password_encrypted FROM entries WHERE title = ?",
                (query_title,),
            )
            row = cursor.fetchone()
        if row:
            title, login_value, encrypted = row
            try:
                decrypted = decrypt_password(encrypted, cipher)
                selected_entry = {
                    "title": title,
                    "login": login_value,
                    "password": decrypted,
                }
            except InvalidToken:
                flash("Не удалось расшифровать пароль. Проверьте файл .key.", "error")
        else:
            flash(f"Запись '{query_title}' не найдена.", "error")

    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT title, login FROM entries ORDER BY title COLLATE NOCASE")
        entries = [{"title": row[0], "login": row[1]} for row in cursor.fetchall()]

    return render_template("index.html", entries=entries, selected_entry=selected_entry)


if __name__ == "__main__":
    app.run(debug=True, port=5003)
