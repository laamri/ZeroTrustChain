"""US-040: existing updateRecipients primitive, local publisher signature, receipt tracking."""
import pytest
from ztc_auth import ProblemError

from tests.test_ledger import ORG_X, PUB, SHARING, ADMIN, keys, make_ledger, op

BODY = {"action": "update_recipients", "publication_id": PUB, "version": 2, "recipients": [ORG_X]}


def test_recipient_change_uses_existing_primitive_and_publisher_signature(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    operation = op()
    task = ledger.submit(operation, BODY, SHARING)
    assert task.state == "submitted"
    assert chain.sent[0]["fn"] == "updateRecipients"
    assert chain.sent[0]["args"] == (PUB, 2, [ORG_X])
    assert chain.sent[0]["from"] == keys["publisher"][1].address
    assert ledger.submit(operation, BODY, SHARING).tx_hash == task.tx_hash and len(chain.sent) == 1
    chain.mine(task.tx_hash, 1)
    assert ledger.get(operation).state == "confirmed"


def test_admin_caller_cannot_change_publication_recipients(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), BODY, ADMIN)
    assert exc.value.code == "ROLE_FORBIDDEN" and not chain.sent


@pytest.mark.parametrize("patch", [{"recipients": []}, {"recipients": ["0x12"]}, {"version": 0},
                                    {"recipients": [ORG_X] * 33}, {"author_org_id": ORG_X}])
def test_invalid_change_is_rejected_before_signing(tmp_path, keys, patch):
    ledger, chain = make_ledger(tmp_path, keys)
    with pytest.raises(ProblemError) as exc:
        ledger.submit(op(), {**BODY, **patch}, SHARING)
    assert exc.value.code == "VALIDATION_FAILED" and not chain.sent


def test_reverted_change_is_never_confirmed(tmp_path, keys):
    ledger, chain = make_ledger(tmp_path, keys)
    task = ledger.submit(op(), BODY, SHARING)
    chain.mine(task.tx_hash, 0)
    assert ledger.get(task.operation_id).state == "reverted"
