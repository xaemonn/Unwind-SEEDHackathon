from __future__ import annotations

import copy

from unwind.journal import Journal, JournalSigner, key_fingerprint
from unwind.receipts import verify_receipt


def test_receipt_verifies_offline_and_rejects_tampering_and_truncation(tmp_path):
    signer = JournalSigner.load_or_create(tmp_path / "key.pem")
    journal = Journal(tmp_path / "journal.db", signer)
    try:
        for n in range(4):
            journal.append(agent="agent", kind="tool_call", args={"n": n})
        receipt = journal.receipt(2)
    finally:
        journal.close()
    trusted = key_fingerprint(signer.public_key)
    assert verify_receipt(receipt, expected_fingerprint=trusted)
    changed = copy.deepcopy(receipt)
    changed["entry"]["args"]["n"] = 99
    assert not verify_receipt(changed, expected_fingerprint=trusted)
    changed = copy.deepcopy(receipt)
    changed["proof"].pop()
    assert not verify_receipt(changed, expected_fingerprint=trusted)
    assert not verify_receipt(receipt, expected_fingerprint="wrong")
    assert not verify_receipt(receipt, expected_fingerprint=trusted, expected_head="wrong")
