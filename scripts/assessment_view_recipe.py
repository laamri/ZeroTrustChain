"""US-045 extension of the disposable registry recipe. No external RPC or operator data."""
import os
import sys

import httpx
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway
from app import assessment_view, main, envelopes, packets
from app.receptions import RequestSigner


def exercise(*, root, work, stack, launch, await_ready, free_port, check, w3, rpc, manifest_file,
             contracts, accounts, transact, owner, owner_http, signing, rsa, pub, assessor, producer, other, expected):
    # A is assessor, B is original producer. C becomes another authorized recipient/assessor.
    transact(contracts['PublicationRegistry'].functions.updateRecipients(pub, 1, [assessor, other]), 'producer')
    gateway = FakeGateway(work / 'viewer-gateway', 'org-b', producer)
    chain_url = f'http://127.0.0.1:{free_port()}'
    mode, calls = {}, []
    class Directory:
        def entry(self, org):
            return dict(org_id=org, status='active', display_name='Synthetic partner', exchange_endpoint='https://assessor.test')
        def request_signer(self): return RequestSigner(producer, 'sig-2026', signing[producer], 20261)
    def transport(request):
        target = request.url.raw_path.decode()
        calls.append(target)
        response = owner_http.get(target, headers=dict(request.headers))
        blob = response.content
        if mode.get('corrupt') and target.endswith('/package') and response.status_code == 200:
            damaged = bytearray(blob); damaged[-1] ^= 1; blob = bytes(damaged)
        return httpx.Response(response.status_code, content=blob, headers=dict(response.headers))
    os.environ.update(ORG_SLUG='org-b', ORG_ID=producer, DATA_DIR=str(work / 'viewer-sharing'),
        GATEWAY_PUBLIC_KEY_FILE=str(gateway.public_key_file), SHARING_CALLER_PUBLIC_DIR=str(work / 'viewer-callers'),
        CHAIN_URL=chain_url)
    viewer = main.create_app(directory=Directory(), exchange_transport=httpx.MockTransport(transport),
        keyring=lambda: envelopes.KeyRing(producer, {f'{producer[2]}-enc-2026': rsa[producer]}))
    http = stack.enter_context(TestClient(viewer, raise_server_exceptions=False))
    environment = dict(os.environ, PYTHONPATH=os.pathsep.join(str(root / p) for p in
        ('services/blockchain', 'libs/ztc_auth', 'libs/ztc_chain')), DATA_DIR=str(work / 'viewer-chain'),
        CHAIN_RPC_URL=rpc, CHAIN_ID='20261', CHAIN_MANIFEST_FILE=str(manifest_file),
        TX_KEY_FILE=str(work / 'producer.key'), CALLER_PUBLIC_KEY_DIR=str(work / 'viewer-callers'),
        RECEIPT_POLL_SECONDS='3600')  # Deliberately leave this new instance's index behind.
    service = launch([sys.executable, '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1',
        '--port', chain_url.rsplit(':', 1)[1], '--no-access-log'], root / 'services/blockchain', environment, name='viewer-chain')
    with httpx.Client(trust_env=False, timeout=3) as client:
        await_ready(service, lambda: client.get(chain_url + '/internal/chain/health').status_code == 200)
        timeline = client.get(chain_url + f'/api/v1/chain/proofs/{pub}/timeline', headers=gateway.headers('reader', 'blockchain'))
    check('view-index-not-up-to-date-is-explicit', timeline.status_code == 200 and timeline.json()['index']['up_to_date'] is False)
    headers = gateway.headers('reader', 'sharing')
    base = assessment_view.BASE.format(publication_id=pub, version=1)
    listing = http.get(base, headers=headers)
    check('view-direct-registry-read-works-with-index-behind', listing.status_code == 200 and len(listing.json()['items']) == 1)
    # Mine a second, contradictory opinion only after checking pending exclusion.
    ctx = packets.PacketContext(pub, 1, other)
    sealed = packets.prepare(dict(schema='cti-share/assessment-plaintext/v1', publication_id=pub, version=1,
        producer_org_id=other, content=dict(author_org_id=producer, verdict='corroborated', confidence=80,
        justification='Synthetic contradictory opinion for consultation acceptance.')), ctx,
        profile='assessment-plaintext.schema.json')
    account = accounts['outsider']
    function = contracts['AssessmentRegistry'].functions.submitAssessment(pub, 1, 1, 80, sealed.ciphertext_sha256)
    w3.provider.make_request('evm_setAutomine', [False])
    try:
        transaction = function.build_transaction(dict(chainId=20261, gas=3_000_000, gasPrice=0,
            nonce=w3.eth.get_transaction_count(account.address, 'pending'), **{'from': account.address}))
        tx_hash = w3.eth.send_raw_transaction(account.sign_transaction(transaction).raw_transaction)
        before = http.get(base, headers=headers)
        check('view-pending-transaction-is-not-a-confirmed-opinion', before.status_code == 200 and len(before.json()['items']) == 1)
        w3.provider.make_request('evm_mine', [])
    finally:
        w3.provider.make_request('evm_setAutomine', [True])
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=10)
    check('view-second-opinion-receipt-mined', receipt.status == 1)
    listed = http.get(base, headers=headers)
    rows = listed.json().get('items', []) if listed.status_code == 200 else []
    check('view-contradictory-opinions-keep-authors-and-version',
        {(r['assessment']['assessor_org_id'], r['assessment']['verdict'], r['assessment']['version']) for r in rows}
        == {(assessor, 'doubtful', 1), (other, 'corroborated', 1)})
    detail_url = base + '/' + assessor + '/justification'
    opened = http.get(detail_url, headers=headers)
    check('view-producer-opens-verified-justification-via-api', opened.status_code == 200 and opened.json().get('justification') == expected
          and opened.json()['integrity']['match'] is True)
    mode['corrupt'] = True
    calls.clear()
    refused = http.get(detail_url, headers=headers)
    check('view-corrupt-detail-refused-before-envelope-fetch', refused.status_code == 409 and expected not in refused.text
          and len(calls) == 1 and calls[0].endswith('/package'))
    mode.clear()
    # No raw payload, key or signed request is returned to the public report.
