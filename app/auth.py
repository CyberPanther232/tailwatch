"""Authentication: local accounts (PBKDF2) and OIDC (authorization code + PKCE)."""

import hashlib
import hmac
import logging
import os
from typing import Optional

from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .db import User, get_db, utcnow

log = logging.getLogger(__name__)

PBKDF2_ITERATIONS = 600_000


class NotAuthenticated(Exception):
    pass


# -- passwords -----------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ITERATIONS, salt.hex(), digest.hex())


def verify_password(password: str, stored: Optional[str]) -> bool:
    try:
        _, iterations, salt, digest = (stored or "").split("$")
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(candidate.hex(), digest)
    except ValueError:
        return False


_DUMMY_HASH = hash_password(os.urandom(8).hex())


def authenticate_local(db: Session, username: str, password: str) -> Optional[User]:
    user = db.scalar(select(User).where(User.provider == "local", User.subject == username))
    if user is None:
        verify_password(password, _DUMMY_HASH)  # same work for unknown users
        return None
    if not verify_password(password, user.password_hash) or not user.is_active:
        return None
    return user


def bootstrap_admin(db: Session, settings: Settings) -> None:
    """Create the admin account from ADMIN_USERNAME / ADMIN_PASSWORD if it does not exist."""
    if not settings.local_auth_enabled:
        return
    exists = db.scalar(select(User).where(User.provider == "local", User.subject == settings.admin_username))
    if exists:
        return
    if not settings.admin_password:
        if not settings.oidc_enabled:
            log.warning("No ADMIN_PASSWORD set and OIDC is not configured: nobody can sign in.")
        return
    db.add(User(provider="local", subject=settings.admin_username, name=settings.admin_username,
                password_hash=hash_password(settings.admin_password)))
    db.commit()
    log.info("Created local admin account %r", settings.admin_username)


# -- OIDC ----------------------------------------------------------------------

def build_oauth(settings: Settings) -> Optional[OAuth]:
    if not settings.oidc_enabled:
        return None
    oauth = OAuth()
    oauth.register(
        name="oidc",
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret or None,
        server_metadata_url=settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs={"scope": settings.oidc_scopes, "code_challenge_method": "S256"},
    )
    return oauth


def oidc_allowed(settings: Settings, claims: dict) -> bool:
    """Apply the optional e-mail / domain allow-lists to validated ID token claims."""
    emails, domains = settings.allowed_emails, settings.allowed_domains
    if not emails and not domains:
        return True  # anyone the identity provider lets through
    email = (claims.get("email") or "").lower()
    if not email or claims.get("email_verified") is False:
        return False
    return email in emails or email.rsplit("@", 1)[-1] in domains


def upsert_oidc_user(db: Session, claims: dict) -> User:
    sub = claims["sub"]
    user = db.scalar(select(User).where(User.provider == "oidc", User.subject == sub))
    name = claims.get("name") or claims.get("preferred_username") or claims.get("email") or sub
    if user is None:
        user = User(provider="oidc", subject=sub, name=name)
        db.add(user)
    user.name, user.email = name, claims.get("email")
    return user


# -- session -------------------------------------------------------------------

def start_session(request: Request, db: Session, user: User) -> None:
    user.last_login_at = utcnow()
    db.commit()
    request.session.clear()
    request.session["uid"] = user.id


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user is None or not user.is_active:
        request.session.clear()
        raise NotAuthenticated()
    return user
