"""US-045: real signed exchange/crypto between assessor and original producer, controlled registry."""
import copy
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from ztc_auth.testing import FakeGateway

from app import assessment_view, assessments, main, envelopes, packets
from app.directory import DirectoryUnavailable
from app.receptions import RequestSigner
from tests.test_assessments import app, client, ready, send, JUSTIFICATION, ORG_A, ORG_B, ORG_C, RSA, PUB, verified


@pytest.fixture
def view_env(app, client, ready, monkeypatch, tmp_path):
    app.state.publisher.ledger.state = 'confirmed'
    task = send(app, client).json()
    assert task['state'] == 'confirmed'
    records = app.state.publisher.ledger.assessed
    app.state.chain.assessments = lambda pub, version: dict(publication_id=pub, version=version,
        assessments=[copy.deepcopy(row) for row in records if row['version'] == version])
    calls, mode = [], {}
    def transport(request):
        target = request.url.raw_path.decode()
        calls.append(target)
        if 'reply' in mode:
            response = mode['reply'](request)
        else:
            result = client.get(target, headers=dict(request.headers))
            response = httpx.Response(result.status_code, content=result.content, headers=dict(result.headers))
        if mode.get('corrupt') and target.endswith('/package') and response.status_code == 200:
            data = bytearray(response.content); data[-1] ^= 1
            return httpx.Response(200, content=bytes(data))
        if mode.get('withdraw') and target.endswith('/key-envelope'):
            app.state.chain.proofs[(PUB, 1)]['status'] = 'withdrawn'
            app.state.chain.proofs[(PUB, 1)]['withdrawn_tx'] = app.state.chain.proofs[(PUB, 1)]['tx']
        return response
    class Directory:
        def __init__(self, org): self.org = org
        def entry(self, org):
            if mode.get('directory_down'): raise DirectoryUnavailable('private endpoint detail')
            return dict(org_id=org, display_name='Organisation synthétique ' + org[-2:], status='active',
                        exchange_endpoint='http://unsafe.test' if mode.get('http') else 'https://assessor.test')
        def request_signer(self):
            return RequestSigner(self.org, 'sig-2026', app.state.assessment_signing[self.org], 20261)
    def peer(org):
        slug = 'org-b' if org == ORG_B else 'org-c'
        gateway = FakeGateway(tmp_path / slug / 'gateway', slug, org)
        monkeypatch.setenv('ORG_ID', org); monkeypatch.setenv('ORG_SLUG', slug)
        monkeypatch.setenv('GATEWAY_PUBLIC_KEY_FILE', str(gateway.public_key_file))
        monkeypatch.setenv('DATA_DIR', str(tmp_path / slug / 'sharing'))
        application = main.create_app(chain=app.state.chain, directory=Directory(org),
            exchange_transport=httpx.MockTransport(transport),
            keyring=lambda: envelopes.KeyRing(org, {f'{org[2]}-enc-2026': RSA[org]}))
        return application, TestClient(application, raise_server_exceptions=False), gateway
    producer, producer_http, gateway = peer(ORG_B)
    yield SimpleNamespace(owner=app, owner_http=client, producer=producer, http=producer_http, gateway=gateway,
                          peer=peer, records=records, calls=calls, mode=mode, task=task)
    producer_http.close()


def url(assessor=None, version=1):
    base = assessment_view.BASE.format(publication_id=PUB, version=version)
    return base + '/' + assessor + '/justification' if assessor else base


def read(env, target, role='reader'):
    return env.http.get(target, headers=env.gateway.headers(role, 'sharing'))


def test_two_conflicting_opinions_keep_attribution_version_and_metadata_only(view_env):
    env = view_env
    env.records.append({**env.records[0], 'assessor_org_id': ORG_C, 'verdict': 'corroborated',
                        'justification_sha256': '0x' + '22' * 32})
    response = read(env, url())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['source'] == 'registry'
    assert [(r['assessment']['assessor_org_id'], r['assessment']['verdict'], r['assessment']['version']) for r in data['items']] == [
        (ORG_A, 'doubtful', 1), (ORG_C, 'corroborated', 1)]
    assert all('justification' not in row['assessment'] for row in data['items'])
    assert JUSTIFICATION not in response.text and env.calls == []
    assert response.headers['cache-control'] == 'no-store'


def test_producer_opens_real_verified_justification_from_assessor(view_env, caplog):
    env = view_env
    response = read(env, url(ORG_A))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['justification'] == JUSTIFICATION
    assert data['assessment']['assessor_org_id'] == ORG_A
    assert data['integrity'] == dict(expected_sha256=env.task['justification_sha256'],
                                    computed_sha256=env.task['justification_sha256'], match=True)
    assert len(env.calls) == 2 and JUSTIFICATION not in caplog.text
    assert response.headers['cache-control'] == 'no-store'


def test_other_recipient_sees_metadata_but_cannot_open_private_audience(view_env):
    env = view_env
    _, http, gateway = env.peer(ORG_C)
    headers = gateway.headers('reader', 'sharing')
    assert http.get(url(), headers=headers).status_code == 404
    env.owner.state.chain.proofs[(PUB, 1)]['recipients'].append(ORG_C)
    listing = http.get(url(), headers=headers)
    assert listing.status_code == 200
    assert listing.json()['items'][0]['justification_access'] == 'restricted'
    denied = http.get(url(ORG_A), headers=headers)
    assert denied.status_code == 404 and JUSTIFICATION not in denied.text and env.calls == []
    http.close()


def test_hash_mismatch_is_refused_before_envelope_fetch(view_env):
    env = view_env; env.mode['corrupt'] = True
    response = read(env, url(ORG_A))
    assert response.status_code == 409 and response.json()['code'] == 'CONFLICT'
    assert JUSTIFICATION not in response.text
    assert len(env.calls) == 1 and env.calls[0].endswith('/package')


def test_withdrawal_during_fetch_does_not_return_plaintext(view_env):
    env = view_env; env.mode['withdraw'] = True
    response = read(env, url(ORG_A))
    assert response.status_code == 410 and JUSTIFICATION not in response.text


def test_directory_down_keeps_org_attribution_but_refuses_detail(view_env):
    env = view_env; env.mode['directory_down'] = True
    listing = read(env, url())
    assert listing.status_code == 200 and listing.json()['items'][0]['display_name'] is None
    response = read(env, url(ORG_A))
    assert response.status_code == 503 and JUSTIFICATION not in response.text


def test_unsafe_endpoint_never_receives_request(view_env):
    env = view_env; env.mode['http'] = True
    assert read(env, url(ORG_A)).status_code == 503 and env.calls == []


@pytest.mark.parametrize('variant', ['duplicate', 'wrong-version', 'bad-verdict', 'too-many'])
def test_incoherent_registry_metadata_fails_closed(view_env, variant):
    env = view_env
    if variant == 'duplicate': env.records.append(copy.deepcopy(env.records[0]))
    if variant == 'wrong-version':
        env.owner.state.chain.assessments = lambda pub, version: dict(publication_id=pub, version=2, assessments=env.records)
    if variant == 'bad-verdict': env.records[0]['verdict'] = 'certain'
    if variant == 'too-many': env.records.extend([copy.deepcopy(env.records[0])] * 33)
    response = read(env, url())
    assert response.status_code == 503 and JUSTIFICATION not in response.text


def test_protected_content_must_match_recorded_verdict(view_env):
    env = view_env
    ctx = packets.PacketContext(PUB, 1, ORG_A)
    sealed = packets.prepare(dict(schema='cti-share/assessment-plaintext/v1', publication_id=PUB, version=1,
        producer_org_id=ORG_A, content=dict(author_org_id=ORG_B, verdict='corroborated', confidence=35,
        justification=JUSTIFICATION)), ctx, profile=assessments.PROFILE)
    wrapped = envelopes.wrap_for_draft(sealed.key, ctx, draft_recipients=[ORG_B],
        recipient_keys={ORG_B: verified(ORG_B)}, producer_key=verified(ORG_A))
    env.records[0]['justification_sha256'] = sealed.ciphertext_sha256
    def reply(request):
        return httpx.Response(200, content=sealed.blob) if request.url.path.endswith('/package') else httpx.Response(
            200, json=next(e for e in wrapped if e.org_id == ORG_B).manifest_entry())
    env.mode['reply'] = reply
    response = read(env, url(ORG_A))
    assert response.status_code == 409 and JUSTIFICATION not in response.text


def test_assessor_can_open_own_confirmed_detail_without_remote_fetch(view_env):
    env = view_env
    response = env.owner_http.get(url(ORG_A), headers=env.owner.state.gateway.headers('reader', 'sharing'))
    assert response.status_code == 200, response.text
    assert response.json()['justification'] == JUSTIFICATION and env.calls == []


def test_withdrawn_publication_keeps_opinions_but_blocks_detail(view_env):
    env = view_env; env.owner.state.chain.proofs[(PUB, 1)]['status'] = 'withdrawn'
    env.owner.state.chain.proofs[(PUB, 1)]['withdrawn_tx'] = env.owner.state.chain.proofs[(PUB, 1)]['tx']
    listing = read(env, url())
    assert listing.status_code == 200 and listing.json()['items'][0]['justification_access'] == 'restricted'
    assert read(env, url(ORG_A)).status_code == 410 and env.calls == []
