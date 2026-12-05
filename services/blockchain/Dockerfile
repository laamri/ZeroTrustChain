FROM python:3.12-slim

# Bibliothèques partagées ztc_auth et ztc_chain, matrice des rôles et schémas : copiées depuis
# libs/ et Docs/contracts/v1 (contextes additionnels Compose), jamais recopiées dans le service.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/ztc ZTC_ROLE_MATRIX_FILE=/opt/ztc/role-matrix.v1.json \
    ZTC_CONTRACT_SCHEMAS_DIR=/opt/ztc/schemas
WORKDIR /app

COPY requirements.txt requirements-dev.txt ./
COPY --from=ztc_auth requirements.txt /opt/ztc/ztc_auth-requirements.txt
COPY --from=ztc_chain requirements.txt /opt/ztc/ztc_chain-requirements.txt
RUN pip install --no-cache-dir -r requirements-dev.txt -r /opt/ztc/ztc_auth-requirements.txt \
    -r /opt/ztc/ztc_chain-requirements.txt

COPY --from=ztc_auth ztc_auth /opt/ztc/ztc_auth
COPY --from=ztc_chain ztc_chain /opt/ztc/ztc_chain
COPY --from=contracts role-matrix.v1.json /opt/ztc/role-matrix.v1.json
COPY --from=contracts schemas /opt/ztc/schemas
# Exemple de manifeste du contrat : lu par les tests de ztc_chain (schemas/../examples).
COPY --from=contracts examples/valid/deployment-manifest.json /opt/ztc/examples/valid/deployment-manifest.json
COPY app ./app
COPY tests ./tests
# Tests de la bibliothèque ztc_chain (manifeste, compatibilité), exécutés avec ceux du service.
COPY --from=ztc_chain tests ./tests_ztc_chain

# /run/ztc/gateway-pub : clé publique des jetons de service (écrite par la passerelle).
# /run/ztc/callers : clés publiques des services appelants (US-013).
# /run/ztc/chain : manifeste de déploiement et fichiers de clé de transaction, montés en lecture
# seule quand l'adaptateur de registre est activé (CHAIN_RPC_URL, CHAIN_MANIFEST_FILE, *_KEY_FILE).
RUN useradd --uid 10001 --no-create-home app \
 && mkdir -p /data /run/ztc/gateway-pub /run/ztc/callers /run/ztc/chain \
 && chown app:app /data /run/ztc/gateway-pub
USER app

EXPOSE 8003
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8003"]
