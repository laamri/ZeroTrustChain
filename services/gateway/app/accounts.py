"""Initialisation contrôlée des comptes locaux d'une organisation.

Exécuté par l'opérateur dans le conteneur de la passerelle de l'organisation :

    python -m app.accounts create --username alice --role org_admin   # mot de passe demandé (masqué)
    python -m app.accounts create --username alice --role reader --password-stdin
    python -m app.accounts seed-demo                                   # comptes de démonstration
    python -m app.accounts disable --username alice
    python -m app.accounts enable --username alice
    python -m app.accounts list

Règles :
- le rôle `coordinator` n'existe que sur l'instance de gouvernance (ORG_KIND=governance),
  qui n'accepte que ce rôle ;
- aucun compte existant n'est écrasé ;
- `seed-demo` génère des mots de passe aléatoires et les affiche **une seule fois** sur la
  sortie standard de l'opérateur ; seuls les hachages Argon2id sont stockés ;
- aucune commande n'affiche de hachage ni de mot de passe stocké.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
from pathlib import Path

from app import passwords
from app.config import Settings, load_settings
from app.store import ROLES, Store

DEFAULT_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "demo-users.json"


def allowed_roles(settings: Settings) -> tuple[str, ...]:
    return ("coordinator",) if settings.org_kind == "governance" else ("org_admin", "contributor", "reader")


def check_role(settings: Settings, role: str) -> None:
    if role not in ROLES:
        raise SystemExit(f"rôle inconnu : {role}")
    if role not in allowed_roles(settings):
        raise SystemExit(f"rôle {role} interdit sur une instance {settings.org_kind}")


def open_store(settings: Settings) -> Store:
    return Store(settings.data_dir / "gateway.sqlite3")


def create_user(settings: Settings, store: Store, username: str, role: str, password: str, *, disabled: bool = False):
    check_role(settings, role)
    try:
        passwords.check_policy(password)
    except passwords.PasswordPolicyError as exc:
        raise SystemExit(str(exc)) from None
    try:
        return store.create_user(username, passwords.hash_password(password), role, disabled=disabled)
    except ValueError as exc:
        raise SystemExit(f"{username} : {exc}") from None


def read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Mot de passe (12 caractères minimum) : ")
    if first != getpass.getpass("Confirmer le mot de passe : "):
        raise SystemExit("les deux saisies diffèrent")
    return first


def seed_demo(settings: Settings, store: Store, fixtures: Path) -> list[tuple[str, str, str, bool]]:
    data = json.loads(fixtures.read_text(encoding="utf-8"))
    entries = data.get("organizations", {}).get(settings.org_slug, [])
    created = []
    for entry in entries:
        username, role, disabled = entry["username"], entry["role"], bool(entry.get("disabled", False))
        if store.get_user_by_username(username) is not None:
            continue
        password = secrets.token_urlsafe(18)  # 24 caractères, ~144 bits
        create_user(settings, store, username, role, password, disabled=disabled)
        created.append((username, role, password, disabled))
    return created


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.accounts", description="Comptes locaux de la passerelle")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("create", help="créer un compte")
    c.add_argument("--username", required=True)
    c.add_argument("--role", required=True, choices=ROLES)
    c.add_argument("--password-stdin", action="store_true", help="lire le mot de passe sur l'entrée standard")
    s = sub.add_parser("seed-demo", help="créer les comptes de démonstration de cette organisation")
    s.add_argument("--fixtures", type=Path, default=Path(os.environ.get("DEMO_USERS_FILE", DEFAULT_FIXTURES)))
    for name in ("disable", "enable"):
        sub.add_parser(name).add_argument("--username", required=True)
    sub.add_parser("list", help="lister les comptes (sans mot de passe ni hachage)")
    args = parser.parse_args(argv)

    settings = load_settings()
    store = open_store(settings)
    try:
        if args.command == "create":
            check_role(settings, args.role)
            user = create_user(settings, store, args.username, args.role, read_password(args.password_stdin))
            print(f"compte créé : {user.username} ({user.role}) user_id={user.user_id}")
        elif args.command == "seed-demo":
            created = seed_demo(settings, store, args.fixtures)
            if not created:
                print("aucun compte créé (déjà présents ou aucun compte prévu pour cette organisation)")
            else:
                print(f"Comptes de démonstration créés pour {settings.org_slug}. Mots de passe affichés UNE SEULE FOIS,")
                print("non stockés en clair : notez-les dans un gestionnaire de mots de passe.")
                for username, role, password, disabled in created:
                    print(f"  {username:<16} {role:<12} {password}{'  (désactivé)' if disabled else ''}")
        elif args.command in ("disable", "enable"):
            if not store.set_disabled(args.username, args.command == "disable"):
                raise SystemExit("compte introuvable")
            print(f"{args.username} : {'désactivé (sessions révoquées)' if args.command == 'disable' else 'réactivé'}")
        elif args.command == "list":
            for u in store.list_users():
                print(f"{u.username:<16} {u.role:<12} {'désactivé' if u.disabled else 'actif':<10} {u.user_id}")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
