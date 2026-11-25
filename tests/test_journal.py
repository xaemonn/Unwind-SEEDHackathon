from __future__ import annotations

import json
import sqlite3

from blast_radius.journal import Journal, JournalSigner, compute_hash, canonical_json, verify_journal, _row_to_entry


def _journal(tmp_path) -> tuple[Journal, JournalSigner]:
    signer = JournalSigner.load_or_create(tmp_path / "key.pem")
    journal = Journal(tmp_path / "journal.db", signer)
    for i in range(3):
        journal.append(agent="pricing-agent", kind="tool_call", tool="update_product", resource="product:X",
                       args={"i": i}, before={"price_paise": i}, after={"price_paise": i + 1})
    return journal, signer


def test_untouched_journal_verifies(tmp_path):
    journal, signer = _journal(tmp_path)
    journal.close()
    report = verify_journal(tmp_path / "journal.db", signer.public_key)
    assert report.ok and report.entries == 3 and report.head_seq == 3


def test_editing_an_entry_is_detected(tmp_path):
    journal, signer = _journal(tmp_path)
    journal.close()
    with sqlite3.connect(tmp_path / "journal.db") as conn:
        conn.execute("UPDATE entries SET after = ? WHERE seq = 2", (canonical_json({"price_paise": 999}),))
    report = verify_journal(tmp_path / "journal.db", signer.public_key)
    assert not report.ok and any(p.startswith("seq 2:") and "edited" in p for p in report.problems)


def test_rehashing_after_an_edit_is_caught_by_the_signatures(tmp_path):
    journal, signer = _journal(tmp_path)
    journal.close()
    conn = sqlite3.connect(tmp_path / "journal.db")
    conn.row_factory = sqlite3.Row
    prev_hash = None
    for row in conn.execute("SELECT * FROM entries ORDER BY seq").fetchall():
        entry = _row_to_entry(row)
        body = entry.body()
        if entry.seq == 2:
            body["after"] = {"price_paise": 999}
        if prev_hash is not None:
            body["prev_hash"] = prev_hash
        prev_hash = compute_hash(body)  # a perfectly consistent chain... without the private key
        conn.execute("UPDATE entries SET after = ?, prev_hash = ?, hash = ? WHERE seq = ?",
                     (json.dumps(body["after"]), body["prev_hash"], prev_hash, entry.seq))
    conn.commit()
    conn.close()
    report = verify_journal(tmp_path / "journal.db", signer.public_key)
    assert not report.ok
    assert all("signature" in p for p in report.problems)


def test_deleting_an_entry_is_detected(tmp_path):
    journal, signer = _journal(tmp_path)
    journal.close()
    with sqlite3.connect(tmp_path / "journal.db") as conn:
        conn.execute("DELETE FROM entries WHERE seq = 2")
    report = verify_journal(tmp_path / "journal.db", signer.public_key)
    assert not report.ok and any("seq 3" in p for p in report.problems)


def test_a_different_key_does_not_verify(tmp_path):
    journal, _ = _journal(tmp_path)
    journal.close()
    other = JournalSigner.load_or_create(tmp_path / "other.pem")
    assert not verify_journal(tmp_path / "journal.db", other.public_key).ok


def test_reopening_continues_the_chain(tmp_path):
    journal, signer = _journal(tmp_path)
    journal.close()
    reopened = Journal(tmp_path / "journal.db", JournalSigner.load_or_create(tmp_path / "key.pem"))
    entry = reopened.append(agent="ap-agent", kind="control")
    reopened.close()
    assert entry.seq == 4
    assert verify_journal(tmp_path / "journal.db", signer.public_key).ok
