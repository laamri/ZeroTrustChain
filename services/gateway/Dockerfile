FROM python:3.12-slim

# Bibliothèque partagée ztc_auth et matrice des rôles : copiées depuis libs/ztc_auth et
# Docs/contracts/v1 (contextes additionnels Compose), jamais recopiées dans le service.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/ztc ZTC_ROLE_MATRIX_FILE=/opt/ztc/role-matrix.v1.json
WORKDIR /app

COPY requirements.txt requirements-dev.txt ./
COPY --from=ztc_auth requirements.txt /opt/ztc/ztc_auth-requirements.txt
RUN pip install --no-cache-dir -r requirements-dev.txt -r /opt/ztc/ztc_auth-requirements.txt

COPY --from=ztc_auth ztc_auth /opt/ztc/ztc_auth
COPY --from=contracts role-matrix.v1.json /opt/ztc/role-matrix.v1.json
COPY app ./app
COPY fixtures ./fixtures
COPY tests ./tests
# Tests de la bibliothèque partagée, exécutés avec ceux de la passerelle.
COPY --from=ztc_auth tests ./tests_ztc_auth

# /run/ztc/gateway-pub : volume de la clé publique des jetons de service (écrit par la passerelle).
RUN useradd --uid 10001 --no-create-home app \
 && mkdir -p /data /run/ztc/gateway-pub \
 && chown app:app /data /run/ztc/gateway-pub
USER app

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
