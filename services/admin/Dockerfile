FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/ztc ZTC_CONTRACT_SCHEMAS_DIR=/opt/ztc/contracts/v1/schemas \
    DIRECTORY_CONTRACTS_DIR=/opt/ztc/contracts DATA_DIR=/data \
    ZTC_ROLE_MATRIX_FILE=/opt/ztc/contracts/v1/role-matrix.v1.json
WORKDIR /workspace/services/admin
COPY requirements.txt ./
COPY --from=ztc_auth requirements.txt /opt/ztc/auth-requirements.txt
COPY --from=ztc_chain requirements.txt /opt/ztc/chain-requirements.txt
RUN pip install --no-cache-dir -r requirements.txt -r /opt/ztc/auth-requirements.txt -r /opt/ztc/chain-requirements.txt
COPY --from=ztc_auth ztc_auth /opt/ztc/ztc_auth
COPY --from=ztc_chain ztc_chain /opt/ztc/ztc_chain
COPY --from=crypto ctishare_crypto.py /opt/ztc/ctishare_crypto.py
COPY --from=contracts v1/schemas /opt/ztc/contracts/v1/schemas
COPY --from=contracts public-key-directory/directory.schema.json /opt/ztc/contracts/public-key-directory/directory.schema.json
COPY --from=contracts v1/role-matrix.v1.json /opt/ztc/contracts/v1/role-matrix.v1.json
COPY app ./app
RUN useradd --uid 10001 --no-create-home app && mkdir -p /data /run/ztc/tls /run/ztc/admission /run/ztc/chain /run/ztc/admin-caller-pub \
    && chown app:app /data /run/ztc/admin-caller-pub
USER app
EXPOSE 8444
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8444", "--ssl-certfile", "/run/ztc/tls/server.pem", "--ssl-keyfile", "/run/ztc/tls/server.key", "--no-proxy-headers", "--no-access-log"]

FROM base AS test
USER root
COPY requirements-dev.txt ./
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests ./tests
COPY --from=contracts public-key-directory /workspace/Docs/contracts/public-key-directory
COPY --from=contracts v1/schemas /workspace/Docs/contracts/v1/schemas
COPY --from=contracts v1/openapi/admin.openapi.yaml /workspace/Docs/contracts/v1/openapi/admin.openapi.yaml
COPY --from=contracts v1/examples/valid/deployment-manifest.json /workspace/Docs/contracts/v1/examples/valid/deployment-manifest.json
COPY --from=contracts v1/crypto/vectors/test-keys/*.pub.pem /workspace/Docs/contracts/v1/crypto/vectors/test-keys/
USER app
CMD ["python", "-m", "unittest", "discover", "-s", "tests", "-v"]

# Default image contains neither tests nor test key material.
FROM base AS runtime
