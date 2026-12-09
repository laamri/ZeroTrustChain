FROM python:3.12-slim

# Bibliothèque partagée ztc_auth, matrice des rôles et schémas : copiés depuis libs/ztc_auth et
# Docs/contracts/v1 (contextes additionnels Compose), jamais recopiés dans le service.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/ztc ZTC_ROLE_MATRIX_FILE=/opt/ztc/role-matrix.v1.json \
    ZTC_CONTRACT_SCHEMAS_DIR=/opt/ztc/schemas ZTC_CRYPTO_VECTORS_DIR=/opt/ztc/crypto-vectors
WORKDIR /app

COPY requirements.txt requirements-dev.txt ./
COPY --from=ztc_auth requirements.txt /opt/ztc/ztc_auth-requirements.txt
RUN pip install --no-cache-dir -r requirements-dev.txt -r /opt/ztc/ztc_auth-requirements.txt

COPY --from=ztc_auth ztc_auth /opt/ztc/ztc_auth
COPY --from=crypto ctishare_crypto.py /opt/ztc/ctishare_crypto.py
COPY --from=contracts role-matrix.v1.json /opt/ztc/role-matrix.v1.json
COPY --from=contracts schemas /opt/ztc/schemas
# Vecteur du paquet CTI1 pour les tests croisés (US-022) ; jamais les clés de test PEM.
COPY --from=contracts crypto/vectors/packet-v1.json /opt/ztc/crypto-vectors/packet-v1.json
COPY app ./app
COPY tests ./tests

# /run/ztc/gateway-pub : volume de la clé publique des jetons de service (écrit par la passerelle).
# /run/ztc/sharing-caller-pub (US-021) : clé publique d'appelant lue par CTI, écrite ici au démarrage.
RUN useradd --uid 10001 --no-create-home app \
 && mkdir -p /data /run/ztc/gateway-pub /run/ztc/sharing-caller-pub \
 && chown app:app /data /run/ztc/gateway-pub /run/ztc/sharing-caller-pub
USER app

EXPOSE 8002
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8002"]
