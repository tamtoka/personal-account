import time
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy


db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32, collation="NOCASE"), nullable=False, unique=True)
    email = db.Column(db.String(254, collation="NOCASE"), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    display_name = db.Column(db.String(60), nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    title = db.Column(db.String(80), nullable=False)
    body = db.Column(db.Text, nullable=False)


class LoginSession(db.Model):
    __tablename__ = "login_sessions"
    digest = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.ForeignKey("users.id"), nullable=False)
    expires_at = db.Column(db.Integer, nullable=False, index=True)

    @property
    def expired(self):
        return self.expires_at <= time.time()
