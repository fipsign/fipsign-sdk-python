"""
Batch seals: many records under one seal, each of them provable on its own.

The records are the leaves of a Merkle tree, in the shape of RFC 6962 (a node without a pair goes up a level as it is),
and what FIPSign seals is a short text with the number of records and the root. Every record is hashed with a salt of its
own, made from a secret of the batch: the proof of one record carries hashes of others, and without a salt records that
are short and predictable (a meter, a time, a value) could be guessed from them.

The JS SDK and fipsign.dev/seal compute the same: change them together. No network here: the calls are in seal.py.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Union

from .errors import PQAuthError
from .mandate_audit import _b64decode

BATCH_DOMAIN = "FIPSIGN-BATCH-v1\n"
_MAX_BATCH_COUNT = 2 ** 32
_MAX_PROOF_PATH = 32
_HEX_64 = re.compile(r"[0-9a-f]{64}")
_HEX_128 = re.compile(r"[0-9a-f]{128}")

BatchRecord = Union[str, bytes, bytearray, memoryview]


def _record_bytes(record: Any) -> bytes:
    if isinstance(record, (bytes, bytearray, memoryview)):
        return bytes(record)
    if isinstance(record, str):
        try:
            return record.encode("utf-8")
        except UnicodeEncodeError:   # half a character: it has no bytes
            pass
    raise PQAuthError("A record is a text or bytes. Turn an object into a text once, and keep that exact text", "INVALID_ARGUMENT")


# The first byte keeps a record from ever passing for a node of the tree, and a node for a record.
def _leaf_hash(salt: bytes, record: bytes) -> bytes:
    return hashlib.sha512(b"\x00" + salt + record).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha512(b"\x01" + left + right).digest()


def _salt_of(secret: bytes, index: int) -> bytes:
    return hmac.new(secret, str(index).encode("ascii"), hashlib.sha512).digest()[:32]


def _batch_tree(records: Sequence[BatchRecord], secret: bytes) -> List[List[bytes]]:
    """The levels of the tree: the leaves first, the root last."""
    level = [_leaf_hash(_salt_of(secret, i), _record_bytes(record)) for i, record in enumerate(records)]
    levels = [level]
    while len(level) > 1:
        level = [
            _node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]
        levels.append(level)
    return levels


def _batch_document(count: int, root: str) -> bytes:
    return f"{BATCH_DOMAIN}count={count}\nroot={root}\n".encode("ascii")


def _is_batch(batch: Any) -> bool:
    return (
        isinstance(batch, dict)
        and batch.get("fipsignBatch") == 1
        and isinstance(batch.get("secret"), str) and bool(_HEX_64.fullmatch(batch["secret"]))
        and isinstance(batch.get("root"), str) and bool(_HEX_128.fullmatch(batch["root"]))
        and type(batch.get("count")) is int and batch["count"] >= 1
        and isinstance(batch.get("seal"), dict)
    )


def batch_proof(batch: Dict[str, Any], records: Sequence[BatchRecord], index: int) -> Dict[str, Any]:
    """
    The proof of one record of a batch made with pq.seal.create_batch(). No network and no tokens. ``records`` are all
    of them, in the order they were sealed, exactly as they were.

    Examples
    --------
    >>> proof = batch_proof(batch, records, 41)
    >>> Path("reading-41.proof.json").write_text(json.dumps(proof), "utf-8")
    """
    if not _is_batch(batch):
        raise PQAuthError('That is not the "batch" that pq.seal.create_batch() returned', "INVALID_BATCH")
    if not isinstance(records, (list, tuple)) or len(records) != batch["count"]:
        raise PQAuthError(f"This batch has {batch['count']} records: pass all of them, in the order they were sealed", "INVALID_BATCH")
    if type(index) is not int or not 0 <= index < batch["count"]:
        raise PQAuthError(f'"index" goes from 0 to {batch["count"] - 1}', "INVALID_ARGUMENT")
    secret = bytes.fromhex(batch["secret"])
    levels = _batch_tree(records, secret)
    if levels[-1][0].hex() != batch["root"]:
        raise PQAuthError(
            "These are not the records that were sealed: the same ones, in the same order, exactly as they were", "INVALID_BATCH"
        )

    path, i = [], index
    for level in levels[:-1]:
        sibling = i ^ 1
        if sibling < len(level):
            path.append(level[sibling].hex())
        i //= 2
    record = records[index]
    return {
        "fipsignProof": 1,
        **({"record": record} if isinstance(record, str) else {"recordBase64": base64.b64encode(_record_bytes(record)).decode("ascii")}),
        "index": index,
        "count": batch["count"],
        "salt": _salt_of(secret, index).hex(),
        "path": path,
        "seal": batch["seal"],
    }


class _Opened(NamedTuple):
    record: Union[str, bytes]
    index: int
    count: int
    seal: Any
    document: bytes


def _open_proof(proof: Any) -> Optional[_Opened]:
    """What a proof claims: its record, and the text that must have been sealed for it to be true. None: not a proof."""
    if not isinstance(proof, dict) or proof.get("fipsignProof") != 1:
        return None
    index, count, salt, path = (proof.get(name) for name in ("index", "count", "salt", "path"))
    if type(count) is not int or type(index) is not int or not 0 <= index < count <= _MAX_BATCH_COUNT:
        return None
    if not isinstance(salt, str) or not _HEX_64.fullmatch(salt):
        return None
    if not isinstance(path, list) or len(path) > _MAX_PROOF_PATH:
        return None
    if not all(isinstance(step, str) and _HEX_128.fullmatch(step) for step in path):
        return None
    if ("record" in proof) == ("recordBase64" in proof):
        return None
    raw = proof["record"] if "record" in proof else proof["recordBase64"]
    if not isinstance(raw, str):
        return None

    try:
        record = raw if "record" in proof else _b64decode(raw)
        node = _leaf_hash(bytes.fromhex(salt), _record_bytes(record))
    except (ValueError, PQAuthError):   # not base64, or not a text
        return None
    used, i, width = 0, index, count
    while width > 1:
        if i ^ 1 < width:               # without a pair on this level, it went up as it is
            if used == len(path):
                return None
            other = bytes.fromhex(path[used])
            used += 1
            node = _node_hash(node, other) if i % 2 == 0 else _node_hash(other, node)
        i, width = i // 2, (width + 1) // 2
    if used != len(path):
        return None
    return _Opened(record, index, count, proof.get("seal"), _batch_document(count, node.hex()))
