"""The witness: countersigns the journal head from outside, and catches history rebuilt with the gateway's own key."""

from __future__ import annotations

import pytest

from unwind.journal import KIND_CONTROL, Journal, JournalSigner, verify_journal
from unwind.witness import Witness, compare, verify_checkpoint

pytestmark = pytest.mark.anyio


class Control:
    """The two control calls the witness uses, served from a journal in this process."""

    def __init__(self, journal: Journal) -> None:
        self.journal = journal

    async def health(self):
        seq, head = self.journal.head()
        return {"journal_head_seq": seq, "journal_head_hash": head}

    async def receipt(self, seq):
        return self.journal.receipt(seq)


def write(journal: Journal, *notes: str) -> None:
    for note in notes:
        journal.append(agent="pricing-agent", kind=KIND_CONTROL, meta={"note": note})


async def test_checkpoints_follow_the_journal_and_anyone_can_check_them(tmp_path):
    journal = Journal(tmp_path / "j.db", JournalSigner.load_or_create(tmp_path / "k.pem"))
    witness, control = Witness(tmp_path / "witness"), Control(journal)
    write(journal, "a", "b")
    first = await witness.observe(control)
    assert first["seq"] == 2 and await witness.observe(control) is None  # nothing new: nothing signed
    write(journal, "c")
    second = await witness.observe(control)
    assert second["seq"] == 3 and second["journal_key"] == first["journal_key"]
    pem = witness.signer.public_pem().decode()
    assert all(verify_checkpoint(c, pem) for c in witness.checkpoints())
    assert not verify_checkpoint({**second, "head_hash": "0" * 64}, pem)  # a forged checkpoint fails
    hashes = {e.seq: e.hash for e in journal.entries()}
    assert compare(witness.checkpoints(), hashes)["ok"]
    journal.close()


async def test_history_rebuilt_with_the_gateways_own_key_is_caught(tmp_path):
    signer = JournalSigner.load_or_create(tmp_path / "k.pem")
    real = Journal(tmp_path / "real.db", signer)
    write(real, "refund to ACC-EXT-7781", "b")
    witness = Witness(tmp_path / "witness")
    await witness.observe(Control(real))
    # Someone with the key rebuilds the journal without the bad refund. It verifies on its own...
    forged = Journal(tmp_path / "forged.db", signer)
    write(forged, "nothing to see", "b", "c")
    assert verify_journal(tmp_path / "forged.db", signer.public_key).ok
    # ...but not against the witness.
    made = await witness.observe(Control(forged))
    assert made["conflict"].startswith("history was rewritten")
    assert await witness.observe(Control(forged)) is None  # it stops vouching
    report = compare(witness.checkpoints(), {e.seq: e.hash for e in forged.entries()})
    assert not report["ok"] and report["mismatched"][0]["seq"] == 2
    real.close()
    forged.close()


async def test_a_new_journal_key_is_a_conflict(tmp_path):
    a = Journal(tmp_path / "a.db", JournalSigner.load_or_create(tmp_path / "a.pem"))
    b = Journal(tmp_path / "b.db", JournalSigner.load_or_create(tmp_path / "b.pem"))
    write(a, "x")
    write(b, "x", "y")
    witness = Witness(tmp_path / "witness")
    await witness.observe(Control(a))
    assert "different key" in (await witness.observe(Control(b)))["conflict"]
    a.close()
    b.close()
