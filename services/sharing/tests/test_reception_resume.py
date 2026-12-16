"""US-058 : reprise durable, signatures vérifiées, crypto réelle, CTI idempotent simulé."""
import json
import pytest
from ztc_auth import ProblemError
from app.receptions import Receiver, ReceptionStore
from tests.test_receptions import app, client, offer, start, PUB, OP
from tests.test_imports import cti

BASE = '/api/v1/sharing/receptions'


def history(app, client, role='reader'):
    return client.get(BASE, params={'publication_id': PUB, 'version': 1},
                      headers=app.state.gateway.headers(role, 'sharing'))


def retry(app, client, task, role='contributor'):
    return client.post(f"{BASE}/{task['import_id']}/retry", headers=app.state.gateway.headers(role, 'sharing'))


def test_restart_after_network_failure_recovers_same_task(app, client):
    offer(app)
    app.state.producer.down = True
    assert start(app, client).status_code == 503
    task = history(app, client).json()['items'][0]
    assert task['state'] == 'discovered'
    old = app.state.receiver
    app.state.receiver = Receiver(org_id=old.org_id, store=ReceptionStore(old.store.path.parent),
        chain=old.chain, directory=old.directory, client=old.client, keyring=old.keyring, cti=old.cti)
    app.state.producer.down = False
    response = retry(app, client, task)
    assert response.status_code == 202, response.text
    assert response.json()['import_id'] == task['import_id']
    assert response.json()['operation_id'] == OP
    assert response.json()['state'] == 'verified'
    assert len(history(app, client).json()['items']) == 1
    # Le producteur vérifie réellement signature et nonce ; la seconde reprise doit aussi réussir.
    assert retry(app, client, task).json()['state'] == 'verified'
    assert len(app.state.producer.requests) == 4


@pytest.mark.parametrize('change', ['withdraw', 'revoke', 'suspend'])
def test_current_rights_checked_before_any_new_transmission(app, client, change):
    offer(app)
    task = start(app, client).json()
    if change == 'withdraw': app.state.chain.proofs[(PUB, 1)]['status'] = 'withdrawn'
    if change == 'revoke': app.state.chain.proofs[(PUB, 1)]['recipients'] = []
    if change == 'suspend': app.state.chain.status = lambda org: 'suspended'
    before = len(app.state.producer.requests)
    assert retry(app, client, task).status_code in (403, 404, 410)
    assert len(app.state.producer.requests) == before


def test_altered_local_material_is_discarded_and_never_promoted(app, client):
    offer(app)
    task = start(app, client).json()
    folder = app.state.receiver.store._dir(task['import_id'])
    (folder / 'packet.cti1').write_bytes(b'altered')
    app.state.producer.blob = b'also-altered'
    response = retry(app, client, task)
    assert response.json()['state'] == 'rejected'
    assert response.json()['verification']['match'] is False
    assert not (folder / 'packet.cti1').exists()
    assert not (folder / 'envelope.json').exists()


def test_lost_import_response_retries_one_logical_event(app, client, cti):
    offer(app)
    real_write = cti.write_import
    def lost(request):
        real_write(request)
        raise ProblemError('MISP_UNREACHABLE')
    cti.write_import = lost
    task = start(app, client, auto_import=True).json()
    assert task['state'] == 'verified' and len(cti.events) == 1
    cti.write_import = real_write
    result = retry(app, client, task)
    assert result.status_code == 202, result.text
    assert result.json()['state'] == 'imported'
    before = len(app.state.producer.requests)
    assert retry(app, client, task).json()['misp_event_uuid'] == result.json()['misp_event_uuid']
    assert len(app.state.producer.requests) == before
    assert len(cti.events) == 1


def test_reader_can_follow_but_cannot_resume_and_anonymous_is_denied(app, client):
    offer(app)
    task = start(app, client).json()
    assert history(app, client).status_code == 200
    assert retry(app, client, task, 'reader').status_code == 403
    assert client.get(BASE, params={'publication_id': PUB, 'version': 1}).status_code == 401
