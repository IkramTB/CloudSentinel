"""Serveur de validation. Les écritures sont limitées à une copie privée éphémère."""
from pathlib import Path
import secrets
import os
import sqlite3
import sys
import tempfile
import threading

import uvicorn
from app.services import accounts, database
from app.main import create_app


def main():
    secret = sys.stdin.readline().strip()
    if len(secret) < 32:
        raise SystemExit("Secret temporaire absent")
    original = database.DATABASE_PATH.resolve()
    with tempfile.TemporaryDirectory(prefix="cs-ui-") as folder:
        copy = Path(folder) / "validation.db"
        with sqlite3.connect(original.as_uri() + "?mode=ro", uri=True) as src, sqlite3.connect(copy) as dst:
            if src.execute("pragma user_version").fetchone()[0] != 7:
                raise SystemExit("Schéma inattendu")
            src.backup(dst)
            actor = dst.execute("select id from security_users where active=1 and role='admin'").fetchone()[0]
        src.close()
        dst.close()
        database.DATABASE_DIR = copy.parent
        database.DATABASE_PATH = copy
        if database.DATABASE_PATH.resolve() == original or not copy.is_file():
            raise RuntimeError("Isolation SQLite non vérifiée")
        for role in ("admin", "analyst", "observer"):
            accounts.create_account("soc-" + role, secret + role, role, secrets.token_hex(16), actor)
        with sqlite3.connect(copy) as db:
            db.execute("update security_users set active=0 where username not in ('soc-admin','soc-analyst','soc-observer')")
        db.close()
        # Ces options ne concernent que ce processus après redirection et contrôle de la copie.
        os.environ["CLOUDSENTINEL_RETENTION_APPLY"] = "true"
        with sqlite3.connect(copy) as lab:
            lab.execute("INSERT INTO security_audit(at,request_id,event,status) VALUES(1,'fixture','lab.retention',200)")
            lab.execute("UPDATE security_users SET username='lab-inactive' || id WHERE active=0")
        lab.close()
        if sys.argv[1:] == ["--portfolio"]:
            from portfolio import prepare
            prepare(copy)
        server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=18081,
                                               access_log=False, log_level="error"))
        def stop():
            sys.stdin.readline()
            server.should_exit = True
        threading.Thread(target=stop, daemon=True).start()
        timeout = threading.Timer(600, lambda: setattr(server, "should_exit", True))
        timeout.daemon = True
        timeout.start()
        server.run()
        timeout.cancel()


if __name__ == "__main__":
    main()
