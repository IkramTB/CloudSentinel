"""Comptes, sessions et audit dans la base CloudSentinel."""

import argparse
from contextlib import contextmanager
from getpass import getpass
from pathlib import Path
import re
import sqlite3
import time

from app.core.security import (
    DUMMY_PASSWORD_HASH, hash_password, new_token, token_digest, verify_password,
)
from app.services import database


class SecurityUnavailable(RuntimeError):
    """Le stockage de sécurité est indisponible."""


class AccountConflict(RuntimeError):
    """L'opération casserait un invariant de gestion des comptes."""


class InvalidCredentials(RuntimeError):
    """Identité ou mot de passe non validé."""


USERNAME_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,31}$"
PUBLIC_USER = "id, username, role, active, created_at, updated_at, last_login_at"


@contextmanager
def security_connection(write: bool = False):
    try:
        with database.get_connection() as connection:
            if connection.execute("PRAGMA user_version").fetchone()[0] not in (3, 4, 5, 6, 7):
                raise SecurityUnavailable
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
    except sqlite3.Error as exc:
        raise SecurityUnavailable from exc


def audit_row(connection, event, status, request_id, actor_id=None, target_id=None):
    connection.execute("""
        INSERT INTO security_audit(at, request_id, actor_id, target_id, event, status)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (int(time.time()), request_id, actor_id, target_id, event, status))


def audit(event, status, request_id, actor_id=None, *, best_effort=False):
    try:
        with security_connection(write=True) as connection:
            audit_row(connection, event, status, request_id, actor_id)
    except SecurityUnavailable:
        if not best_effort:
            raise


def list_audit(limit: int, before: int | None):
    with security_connection() as connection:
        rows = connection.execute("""
            SELECT id, at, request_id, actor_id, target_id, event, status
            FROM security_audit WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?
        """, (before, before, limit)).fetchall()
    return [dict(row) for row in rows]


def list_users(limit: int, after: int):
    with security_connection() as connection:
        rows = connection.execute(
            f"SELECT {PUBLIC_USER} FROM security_users WHERE id > ? ORDER BY id LIMIT ?",
            (after, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def create_account(username, password, role, request_id, actor_id=None, *, bootstrap=False):
    if not re.fullmatch(USERNAME_PATTERN, username):
        raise ValueError("Nom d'utilisateur invalide.")
    hashed = hash_password(password)
    now = int(time.time())
    with security_connection(write=True) as connection:
        if bootstrap:
            if role != "admin" or connection.execute(
                "SELECT 1 FROM security_users LIMIT 1"
            ).fetchone():
                raise AccountConflict
        elif not is_admin(connection, actor_id):
            raise AccountConflict
        if connection.execute(
            "SELECT 1 FROM security_users WHERE username = ?", (username,)
        ).fetchone():
            raise AccountConflict
        cursor = connection.execute("""
            INSERT INTO security_users(username,password_hash,role,created_at,updated_at)
            VALUES (?, ?, ?, ?, ?)
        """, (username, hashed, role, now, now))
        audit_row(connection, "admin.bootstrap" if bootstrap else "user.created",
                  201, request_id, actor_id, cursor.lastrowid)
        return public_user(connection, cursor.lastrowid)


def public_user(connection, user_id):
    row = connection.execute(
        f"SELECT {PUBLIC_USER} FROM security_users WHERE id = ?", (user_id,)
    ).fetchone()
    return dict(row) if row else None


def is_admin(connection, actor_id):
    return connection.execute("""
        SELECT 1 FROM security_users WHERE id = ? AND role = 'admin' AND active = 1
    """, (actor_id,)).fetchone() is not None


def update_account(user_id, changes, actor_id, request_id):
    with security_connection(write=True) as connection:
        if not is_admin(connection, actor_id):
            raise AccountConflict
        user = public_user(connection, user_id)
        if user is None:
            return None
        role = changes.get("role", user["role"])
        active = changes.get("active", user["active"])
        if role == user["role"] and active == user["active"]:
            return user
        if user_id == actor_id or (
            user["role"] == "admin" and user["active"] and (role != "admin" or not active)
            and connection.execute("""
                SELECT count(*) FROM security_users WHERE role = 'admin' AND active = 1
            """).fetchone()[0] <= 1
        ):
            raise AccountConflict
        connection.execute("""
            UPDATE security_users SET role = ?, active = ?, updated_at = ? WHERE id = ?
        """, (role, active, int(time.time()), user_id))
        connection.execute("DELETE FROM security_sessions WHERE user_id = ?", (user_id,))
        if role != user["role"]:
            audit_row(connection, "user.role_changed", 200, request_id, actor_id, user_id)
        if active != user["active"]:
            audit_row(connection, "user.activated" if active else "user.deactivated",
                      200, request_id, actor_id, user_id)
        return public_user(connection, user_id)


def login(username, password, ttl, request_id):
    with security_connection() as connection:
        user = connection.execute(
            "SELECT id, password_hash, active FROM security_users WHERE username = ?",
            (username,),
        ).fetchone()
    verified = verify_password(password, user["password_hash"] if user else DUMMY_PASSWORD_HASH)
    if not verified or not user or not user["active"]:
        audit("login.denied", 401, request_id)
        raise InvalidCredentials
    token = new_token()
    now = int(time.time())
    with security_connection(write=True) as connection:
        current = connection.execute("""
            SELECT id FROM security_users WHERE id = ? AND active = 1 AND password_hash = ?
        """, (user["id"], user["password_hash"])).fetchone()
        if current:
            connection.execute("""
                DELETE FROM security_sessions WHERE user_id = ? AND expires_at <= ?
            """, (user["id"], now))
            # Keeps at most ten live sessions per user.
            connection.execute("""
                DELETE FROM security_sessions WHERE digest IN (
                    SELECT digest FROM security_sessions WHERE user_id = ?
                    ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET 9
                )
            """, (user["id"],))
            connection.execute(
                "INSERT INTO security_sessions VALUES (?, ?, ?)",
                (token_digest(token), user["id"], now + ttl),
            )
            connection.execute("UPDATE security_users SET last_login_at = ? WHERE id = ?", (now, user["id"]))
            audit_row(connection, "login.success", 200, request_id, user["id"])
        else:
            audit_row(connection, "login.denied", 401, request_id)
    if not current:
        raise InvalidCredentials
    return token


def session_user(digest):
    with security_connection() as connection:
        row = connection.execute("""
            SELECT u.id, u.username, u.role, u.active, u.created_at, u.updated_at, u.last_login_at
            FROM security_sessions s JOIN security_users u ON u.id = s.user_id
            WHERE s.digest = ? AND s.expires_at > ? AND u.active = 1
        """, (digest, int(time.time()))).fetchone()
        return dict(row) if row else None


def logout(user_id, digest, request_id):
    with security_connection(write=True) as connection:
        connection.execute("DELETE FROM security_sessions WHERE digest = ? AND user_id = ?", (digest, user_id))
        audit_row(connection, "logout", 204, request_id, user_id)


def change_password(user_id, old, new, request_id):
    with security_connection() as connection:
        row = connection.execute(
            "SELECT password_hash FROM security_users WHERE id = ? AND active = 1", (user_id,)
        ).fetchone()
    if not row or not verify_password(old, row[0]):
        audit("password.denied", 401, request_id, user_id)
        raise InvalidCredentials
    hashed = hash_password(new)
    with security_connection(write=True) as connection:
        changed = connection.execute("""
            UPDATE security_users SET password_hash = ?, updated_at = ?
            WHERE id = ? AND active = 1 AND password_hash = ?
        """, (hashed, int(time.time()), user_id, row[0])).rowcount
        if not changed:
            raise InvalidCredentials
        connection.execute("DELETE FROM security_sessions WHERE user_id = ?", (user_id,))
        audit_row(connection, "password.changed", 204, request_id, user_id)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Initialisation du premier administrateur.")
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--username", required=True)
    args = parser.parse_args()
    if not args.database.is_file():
        parser.error("La base indiquée doit exister.")
    database.DATABASE_PATH = args.database
    password = getpass("Mot de passe (12 caractères minimum) : ")
    if password != getpass("Confirmation : "):
        parser.error("Confirmation différente.")
    create_account(args.username.lower(), password, "admin", "bootstrap", bootstrap=True)
    print("Premier administrateur créé.")
