import os

# app.main crée l'application à l'import : il lui faut une organisation valide.
os.environ.setdefault("ORG_SLUG", "org-a")
os.environ.setdefault("ORG_ID", "0x67fdc560cc8565032bee5b5c74fcb34096c487dd04c94c79c8b07c08adf720dc")
# Clé publique de passerelle absente à l'import : toute route protégée est refusée.
os.environ.setdefault("GATEWAY_PUBLIC_KEY_FILE", "/nonexistent/service-token-ed25519.pub")
