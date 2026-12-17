#!/usr/bin/env python3
"""Approve the native Desktop login using an isolated local test account.

Run with the companion backend interpreter and the local helper environment.
No email is sent, no tokens are printed, and no hosted database is accepted.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sys
from urllib.parse import parse_qs, urlsplit

DISPLAY_NAME = "Astrea AI local test account"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorization-file", type=Path, required=True)
    args = parser.parse_args()
    expected = "postgresql+psycopg://axiom@127.0.0.1:54419/axiom_dev"
    origin = "https://127.0.0.1:9443"
    if (os.environ.get("DATABASE_URL") != expected or os.environ.get("AXIOM_ENV") != "local"
            or os.environ.get("AXIOM_BASE_URL") != origin or sys.platform != "darwin"):
        raise RuntimeError("this command is restricted to the isolated macOS local test profile")
    from axiom_api.auth.mailer import MemoryAuthMailer
    from axiom_api.auth.native import NativeAuthorizationService
    from axiom_api.auth.service import AuthService
    from axiom_api.core.config import load_settings
    from axiom_api.repositories import Repository
    from axiom_api.schemas import PasswordSignup
    from sqlalchemy import text

    cfg = load_settings()
    repo = Repository(expected)
    root = Path(__file__).resolve().parents[1]
    path = root / ".local/axiom-dev/account.json"
    previous = json.loads(path.read_text()) if path.exists() else None
    account_id = previous["account_id"] if previous else None
    browser_session = None
    if account_id:
        profile = repo.account_profile(account_id)
        # Accounts recorded by an earlier version keep their original name.
        if not profile or profile.get("display_name") != previous.get("display_name", DISPLAY_NAME):
            raise RuntimeError("refusing to reuse an unrelated account")
        with repo.engine.connect() as conn:
            browser_session = conn.execute(text("SELECT id FROM web_sessions WHERE account_id = :account "
                "AND revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC LIMIT 1"),
                {"account": account_id}).scalar()
        if not browser_session:
            raise RuntimeError("local test account requires a fresh browser sign-in")
    else:
        mailer = MemoryAuthMailer()
        auth = AuthService(repo, cfg, mailer)
        email = "axiom-local-" + secrets.token_hex(8) + "@example.com"
        password = secrets.token_urlsafe(36) + "aA1!"
        auth.password_signup(PasswordSignup(email=email, display_name=DISPLAY_NAME))
        auth.verify_email(mailer.messages[-1]["token"], password, None)
        challenge = auth.password_login(email, password, client_ip="127.0.0.1", user_agent="Astrea AI local setup")
        browser = auth.verify_login_code(challenge.challenge_id, mailer.messages[-1]["code"], challenge.browser_token,
                                         client_ip="127.0.0.1", user_agent="Astrea AI local setup")
        account_id, browser_session = browser.account.id, browser.session_id
    login = json.loads(args.authorization_file.read_text())["login"]
    url = urlsplit(login["authorizationUrl"])
    if url.scheme + "://" + url.netloc != origin or url.path != "/native/authorize":
        raise RuntimeError("local authorization origin required")
    query = parse_qs(url.query, strict_parsing=True)
    native = NativeAuthorizationService(repo, cfg)
    native.approve(query["authorization_id"][0], state=query["state"][0], account_id=account_id,
                   authorizing_session_id=browser_session)
    display_name = previous.get("display_name", DISPLAY_NAME) if previous else DISPLAY_NAME
    path.write_text(json.dumps({"account_id": account_id, "display_name": display_name,
                                "origin": origin}) + "\n")
    path.chmod(0o600)
    print(json.dumps({"local_account_ready": True, "native_login_approved": True}))


if __name__ == "__main__":
    main()
