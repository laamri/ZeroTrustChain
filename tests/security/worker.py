"""US-051 isolated lab: production HTTP APIs, explicitly simulated registry/directory.

No test control route is exposed. Only the operator can change the private state file.
"""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
os.environ.update(config["env"])
service = config["service"]
sys.path.insert(0, str(ROOT / "services" / service))
from app.main import create_app

if service == "gateway":
    from app.passwords import hash_password
    application = create_app()
    for role in ("reader", "org_admin"):
        if application.state.store.get_user_by_username(role) is None:
            application.state.store.create_user(role, hash_password(config["password"]), role)
else:
    from cryptography.hazmat.primitives import serialization
    from tests import test_exchange as fixture
    fixture.FILTERED["Event"]["info"] = config["canary"]

    private = Path(config["private"])
    for org in (fixture.ORG_B, fixture.ORG_C):
        key_file = private / (org + ".pem")
        if key_file.exists():
            fixture.SIGNING[org] = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
        else:
            key_file.write_bytes(fixture.SIGNING[org].private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            key_file.chmod(0o600)

    class Registry(fixture.Chain):
        def state(self):
            return json.loads(Path(config["state"]).read_text(encoding="utf-8"))

        def status(self, org):
            if self.state().get("down"):
                from ztc_auth import ProblemError
                raise ProblemError("CHAIN_UNREACHABLE")
            return self.state()["statuses"].get(org, "suspended")

        def proof(self, publication_id, version):
            proof = super().proof(publication_id, version).copy()
            state = self.state()
            proof.update(recipients=state["recipients"], status=state["publication_status"])
            return proof

    application = create_app(directory=fixture.Directory(), chain=Registry())
    seed = private / "proof.json"
    if seed.exists():
        application.state.chain.proofs[(fixture.PUB, 1)] = json.loads(seed.read_text())
    else:
        fixture.publish(application)
        seed.write_text(json.dumps(application.state.chain.proofs[(fixture.PUB, 1)]))
    rsa_file = private / "recipient.pem"
    if not rsa_file.exists():
        rsa_file.write_bytes(fixture.RSA[fixture.ORG_B].private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        rsa_file.chmod(0o600)

import uvicorn
uvicorn.run(application, host="127.0.0.1", port=config["port"], access_log=False,
            log_level="warning", proxy_headers=False,
            ssl_certfile=config["cert"], ssl_keyfile=config["key"])
