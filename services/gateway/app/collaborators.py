"""Collaborateurs d'une organisation (US-016) : invitation, activation, rôle et désactivation.

Routes (Docs/contracts/v1/openapi/gateway.openapi.yaml) :
- GET   /api/v1/auth/users                          org_admin
- POST  /api/v1/auth/users                          org_admin : compte inactif + invitation
- PATCH /api/v1/auth/users/{user_id}                org_admin : rôle et/ou désactivation
- POST  /api/v1/auth/users/{user_id}/invitation     org_admin : nouvelle invitation
- POST  /api/v1/auth/activations                    anonyme   : jeton + mot de passe

Règles :
- l'organisation est celle de cette passerelle : un compte d'une autre organisation n'existe
  pas dans cette base (404) ;
- rôles attribuables : org_admin, contributor, reader ; jamais coordinator ;
- le jeton d'activation est aléatoire (256 bits), renvoyé une seule fois, stocké en SHA-256,
  à usage unique et de durée bornée ; en laboratoire l'administrateur remet le lien localement ;
- un changement de rôle ou une désactivation révoque immédiatement les sessions ouvertes ;
- un administrateur ne modifie pas son propre compte (pas d'auto-promotion ni de verrouillage).
"""
from __future__ import annotations

import logging
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Request
from pydantic import BaseModel, ConfigDict, Field
from ztc_auth import Principal, ProblemError, current_principal

from app import passwords
from app.accounts import allowed_roles
from app.config import Settings
from app.ratelimit import LoginRateLimiter
from app.store import USERNAME_PATTERN, Store, UserStatus, normalize_username

USERS_PATH = "/api/v1/auth/users"
ACTIVATIONS_PATH = "/api/v1/auth/activations"
INVALID_ACTIVATION = "Lien d'activation invalide, expiré ou déjà utilisé."
LOCAL_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")

CollaboratorRole = Literal["org_admin", "contributor", "reader"]

log = logging.getLogger("ztc.gateway.collaborators")


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64)
    role: CollaboratorRole


class UpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: CollaboratorRole | None = None
    disabled: bool | None = None


class ActivationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=passwords.PASSWORD_MIN, max_length=passwords.PASSWORD_MAX)


def iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat().replace("+00:00", "Z")


def view(user: UserStatus) -> dict:
    return {
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role,
        "status": user.status,
        "created_at": user.created_at,
        "invitation_expires_at": iso(user.invitation_expires_at) if user.invitation_expires_at else None,
    }


def install_collaborators(app: FastAPI, settings: Settings, store: Store, limiter: LoginRateLimiter,
                          client_key) -> None:
    def check_assignable(role: str) -> None:
        # Double barrière : le schéma exclut coordinator, l'instance n'accepte que ses propres rôles.
        if role not in allowed_roles(settings) or role == "coordinator":
            raise ProblemError("ROLE_FORBIDDEN", "Rôle non attribuable dans cette organisation.")

    def find(user_id: str) -> UserStatus:
        if not LOCAL_ID.fullmatch(user_id):
            raise ProblemError("NOT_FOUND", "Compte introuvable dans cette organisation.")
        found = store.user_statuses(int(time.time()), user_id)
        if not found:
            raise ProblemError("NOT_FOUND", "Compte introuvable dans cette organisation.")
        return found[0]

    def invite(user_id: str, principal: Principal) -> dict:
        now = int(time.time())
        token = secrets.token_urlsafe(32)
        expires_at = now + settings.activation_ttl_seconds
        store.issue_activation(user_id, token, created_by=principal.user_id, now=now, expires_at=expires_at)
        return {"token": token, "expires_at": iso(expires_at)}

    @app.get(USERS_PATH)
    def list_users(principal: Annotated[Principal, Depends(current_principal)]) -> dict:
        return {"items": [view(u) for u in store.user_statuses(int(time.time()))]}

    @app.post(USERS_PATH, status_code=201)
    def create_user(body: CreateUserRequest, principal: Annotated[Principal, Depends(current_principal)]) -> dict:
        check_assignable(body.role)
        username = normalize_username(body.username)
        if not USERNAME_PATTERN.fullmatch(username):
            raise ProblemError("VALIDATION_FAILED", "Identifiant invalide (3 à 64 caractères : a-z, 0-9, . _ -).")
        # Mot de passe provisoire aléatoire jamais communiqué : le compte reste inutilisable avant activation.
        placeholder = passwords.hash_password(secrets.token_urlsafe(32))
        try:
            user = store.create_user(username, placeholder, body.role, disabled=True)
        except ValueError:
            raise ProblemError("CONFLICT", "Identifiant déjà utilisé dans cette organisation.") from None
        invitation = invite(user.user_id, principal)
        log.info("collaborateur invité organisation=%s user_id=%s role=%s par=%s",
                 settings.org_slug, user.user_id, user.role, principal.user_id)
        return {"user_id": user.user_id, "username": user.username, "role": user.role, "status": "invited",
                "invitation": invitation}

    @app.patch(f"{USERS_PATH}/{{user_id}}")
    def update_user(user_id: str, body: UpdateUserRequest,
                    principal: Annotated[Principal, Depends(current_principal)]) -> dict:
        if body.role is None and body.disabled is None:
            raise ProblemError("VALIDATION_FAILED", "Indiquez un rôle ou un état.")
        target = find(user_id)
        if target.user_id == principal.user_id:
            raise ProblemError("CONFLICT", "Un administrateur ne modifie pas son propre compte.")
        if target.role not in allowed_roles(settings):
            raise ProblemError("ROLE_FORBIDDEN", "Ce compte n'est pas administrable depuis cette organisation.")
        if body.role is not None:
            check_assignable(body.role)
        if body.disabled is False and target.status != "active" and target.invitable:
            raise ProblemError("CONFLICT", "Compte jamais activé : renvoyez une invitation.")
        if body.role is not None:
            store.set_role(target.user_id, body.role)
        if body.disabled is True:
            # Toujours appliqué : ferme les sessions et annule aussi une invitation en cours.
            store.set_disabled_by_id(target.user_id, True)
        elif body.disabled is False and target.status == "disabled":
            store.set_disabled_by_id(target.user_id, False)
        log.info("collaborateur modifié organisation=%s user_id=%s role=%s disabled=%s par=%s",
                 settings.org_slug, target.user_id, body.role, body.disabled, principal.user_id)
        return view(find(target.user_id))

    @app.post(f"{USERS_PATH}/{{user_id}}/invitation", status_code=201)
    def reissue_invitation(user_id: str, principal: Annotated[Principal, Depends(current_principal)]) -> dict:
        target = find(user_id)
        if not target.invitable or target.role not in allowed_roles(settings):
            raise ProblemError("CONFLICT", "Ce compte a déjà été activé.")
        if target.user_id == principal.user_id:
            raise ProblemError("CONFLICT", "Un administrateur ne modifie pas son propre compte.")
        invitation = invite(target.user_id, principal)
        log.info("invitation renouvelée organisation=%s user_id=%s par=%s",
                 settings.org_slug, target.user_id, principal.user_id)
        return invitation

    @app.post(ACTIVATIONS_PATH)
    def activate(body: ActivationRequest, request: Request) -> dict:
        client = client_key(request)
        limiter.check_activation(client)
        try:
            passwords.check_policy(body.password)
        except passwords.PasswordPolicyError as exc:
            raise ProblemError("VALIDATION_FAILED", str(exc)) from None
        user = None
        if TOKEN.fullmatch(body.token):
            user = store.consume_activation(body.token, passwords.hash_password(body.password), int(time.time()))
        if user is None:
            limiter.record_activation_failure(client)
            log.info("activation refusée organisation=%s", settings.org_slug)
            raise ProblemError("UNAUTHENTICATED", INVALID_ACTIVATION)
        log.info("compte activé organisation=%s user_id=%s role=%s", settings.org_slug, user.user_id, user.role)
        return {"username": user.username, "role": user.role, "org_name": settings.org_name}
