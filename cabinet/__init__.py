import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import timedelta
from pathlib import Path

from email_validator import EmailNotValidError, validate_email
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from sqlalchemy import delete
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from .models import LoginSession, Note, User, db


def create_app(config=None):
    app = Flask(__name__, instance_path=os.environ.get("STATE_DIRECTORY"))
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("CABINET_SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI="sqlite:///cabinet.sqlite3",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("CABINET_HTTPS") == "1",
        SESSION_REFRESH_EACH_REQUEST=False,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        MAX_CONTENT_LENGTH=16 * 1024,
        TRUSTED_HOSTS=os.environ["CABINET_HOST"].split(",") if os.environ.get("CABINET_HOST") else None,
    )
    if config:
        app.config.update(config)
    if app.config["SESSION_COOKIE_SECURE"] and not config and not os.environ.get("CABINET_SECRET_KEY"):
        raise RuntimeError("Укажи CABINET_SECRET_KEY для запуска по HTTPS.")
    if app.config["SQLALCHEMY_DATABASE_URI"] == "sqlite:///cabinet.sqlite3":
        Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()
    dummy_hash = generate_password_hash(secrets.token_hex(16))

    @app.before_request
    def load_user_and_verify_csrf():
        if request.method == "POST":
            expected = session.get("csrf", "")
            supplied = request.form.get("csrf", "")
            if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
                abort(400, description="Форма устарела. Обнови страницу и попробуй снова.")
        token = session.get("login_token")
        g.login = db.session.get(LoginSession, token_digest(token)) if token else None
        g.user = db.session.get(User, g.login.user_id) if g.login and not g.login.expired else None

    @app.context_processor
    def forms():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf": session["csrf"]}

    @app.after_request
    def security_headers(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        return response

    @app.get("/")
    def index():
        return redirect(url_for("profile" if g.user else "login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("profile"))
        if request.method == "GET":
            return render_template("auth.html", register=True)
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        error = ""
        if not re.fullmatch(r"[a-zA-Z0-9_]{3,32}", username):
            error = "Логин должен содержать 3–32 латинские буквы, цифры или подчёркивания."
        elif not 8 <= len(password) <= 128:
            error = "Пароль должен содержать от 8 до 128 символов."
        else:
            try:
                email = validate_email(email, check_deliverability=False).normalized.casefold()
            except EmailNotValidError:
                error = "Укажи корректный адрес электронной почты."
        if error:
            return render_template("auth.html", register=True, username=username, email=email, error=error), 400
        db.session.add(User(username=username, email=email, password_hash=generate_password_hash(password)))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return render_template("auth.html", register=True, username=username, email=email,
                                   error="Такой логин или адрес уже используется."), 409
        flash("Аккаунт создан. Теперь можно войти.")
        return redirect(url_for("login"), code=303)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("profile"))
        if request.method == "GET":
            return render_template("auth.html", register=False)
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.session.scalar(db.select(User).filter_by(username=username))
        valid = len(password) <= 128 and check_password_hash(user.password_hash if user else dummy_hash, password)
        if not user or not valid:
            return render_template("auth.html", register=False, username=username,
                                   error="Неверный логин или пароль."), 401
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        db.session.execute(delete(LoginSession).where(LoginSession.expires_at <= now))
        db.session.add(LoginSession(
            digest=token_digest(token), user_id=user.id,
            expires_at=now + int(app.permanent_session_lifetime.total_seconds()),
        ))
        db.session.commit()
        session.clear()
        session.permanent = True
        session["login_token"] = token
        return redirect(url_for("profile"), code=303)

    @app.post("/logout")
    def logout():
        if g.login:
            db.session.delete(g.login)
            db.session.commit()
        session.clear()
        return redirect(url_for("login"), code=303)

    @app.get("/profile")
    def profile():
        if not g.user:
            return redirect(url_for("login"))
        notes = db.session.scalars(db.select(Note).filter_by(user_id=g.user.id).order_by(Note.id.desc())).all()
        return render_template("profile.html", notes=notes)

    @app.post("/profile/settings")
    def update_settings():
        if not g.user:
            abort(401)
        name = request.form.get("display_name", "").strip()
        if len(name) > 60:
            abort(400, description="Имя должно содержать не более 60 символов.")
        g.user.display_name = name
        db.session.commit()
        flash("Настройки сохранены.")
        return redirect(url_for("profile") + "#settings", code=303)

    @app.post("/profile/notes")
    def create_note():
        if not g.user:
            abort(401)
        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        if not 1 <= len(title) <= 80 or not 1 <= len(body) <= 2000:
            abort(400, description="Укажи заголовок до 80 и текст до 2000 символов.")
        db.session.add(Note(user_id=g.user.id, title=title, body=body))
        db.session.commit()
        return redirect(url_for("profile") + "#notes", code=303)

    @app.post("/profile/notes/<int:note_id>/delete")
    def delete_note(note_id):
        if not g.user:
            abort(401)
        note = db.session.scalar(db.select(Note).filter_by(id=note_id, user_id=g.user.id))
        if not note:
            abort(404)
        db.session.delete(note)
        db.session.commit()
        return redirect(url_for("profile") + "#notes", code=303)

    return app


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()
