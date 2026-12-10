"""Test-only service process. Production factories and keys; no alternate business implementation."""
import json
import os
from pathlib import Path
import sys


def main():
    config = json.loads(Path(sys.argv[2]).read_text())
    os.environ.update(config["env"])
    service = sys.argv[1]
    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "services" / service))
    from app.main import create_app
    app = create_app()
    if service == "gateway":
        from app.passwords import hash_password
        if app.state.store.get_user_by_username("admin") is None:
            app.state.store.create_user("admin", hash_password(config["password"]), "org_admin")
            app.state.store.create_user("reader", hash_password(config["password"]), "reader")
    import uvicorn
    options = dict(host="127.0.0.1", port=config["port"], access_log=False, log_level="critical", proxy_headers=False)
    if service == "gateway":
        options.update(ssl_certfile=config["tls_cert"], ssl_keyfile=config["tls_key"])
    uvicorn.run(app, **options)


if __name__ == "__main__":
    main()
