"""Blast Radius: a gateway that keeps receipts for every agent action and can undo one agent's damage."""

__version__ = "0.0.1"

# The gateway's own identity in the journal (rollback actions, control decisions).
GATEWAY_AGENT = "blast-radius"
# Who the journal blames for a change that did not go through the gateway at all.
OUT_OF_BAND = "out-of-band"
