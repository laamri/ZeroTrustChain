FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /workspace
COPY --from=sharing requirements*.txt services/sharing/
COPY --from=ztc_auth requirements.txt libs/ztc_auth/
RUN pip install --no-cache-dir -r services/sharing/requirements-dev.txt -r libs/ztc_auth/requirements.txt
COPY --from=sharing app services/sharing/app
COPY --from=sharing tests services/sharing/tests
COPY --from=ztc_auth ztc_auth libs/ztc_auth/ztc_auth
COPY --from=crypto ctishare_crypto.py tools/contracts/ctishare_crypto.py
COPY --from=contracts . Docs/contracts/v1
COPY --from=cti app/imports.py services/cti/app/imports.py
COPY --from=blockchain app/ledger/indexer.py services/blockchain/app/ledger/indexer.py
COPY --from=tools recovery.py misp_recovery.py tools/
COPY . tests/recovery
ENV PYTHONPATH=/workspace/services/sharing:/workspace/libs/ztc_auth:/workspace/tools:/workspace/tools/contracts \
    ZTC_ROLE_MATRIX_FILE=/workspace/Docs/contracts/v1/role-matrix.v1.json \
    ZTC_CONTRACT_SCHEMAS_DIR=/workspace/Docs/contracts/v1/schemas
RUN useradd --uid 10001 --no-create-home app
USER app
CMD ["python", "-m", "unittest", "discover", "-s", "tests/recovery", "-v"]
