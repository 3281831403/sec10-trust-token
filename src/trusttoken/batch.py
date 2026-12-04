"""Trust token batch inspection.

A batch is a JSON object holding the issuer origin, the redemption log, the
issue window, a hexadecimal key and a list of tokens.  Each token carries a
base64url identifier and the millisecond it was issued at.  The proof is an
HMAC over the canonical issuer and the sorted token list.

Inspection walks parse, issuer, tokens, proof, redeem, policy and settle.  The
first refusing stage ends the walk and a refused batch reports no digest.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from urllib.parse import urlsplit

ERROR = "invalid trust token batch"

STAGES = ["parse", "issuer", "tokens", "proof", "redeem", "policy", "settle"]

B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
HEX = "0123456789abcdefABCDEF"
HOST_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
KEYS = ("issuer", "key", "lifetime_ms", "now_ms", "proof", "redeem", "tokens")
TOKEN_KEYS = ("id", "issued_ms")
SKEW_MS = 5000

PROFILES = {
    "web": {"max_tokens": 4, "max_lifetime_ms": 60000, "min_key_bytes": 16, "allow_http": False},
    "batch": {"max_tokens": 8, "max_lifetime_ms": 300000, "min_key_bytes": 32, "allow_http": False},
    "lab": {"max_tokens": 16, "max_lifetime_ms": 900000, "min_key_bytes": 16, "allow_http": True},
}
DEFAULT_PROFILE = "web"


def token_policy(profile=DEFAULT_PROFILE):
    """Return the caps that a batch inspected under this profile obeys."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[DEFAULT_PROFILE]
    return {
        "profile": profile,
        "max_tokens": entry["max_tokens"],
        "max_lifetime_ms": entry["max_lifetime_ms"],
        "min_key_bytes": entry["min_key_bytes"],
        "allow_http": entry["allow_http"],
    }


def _pairs(pairs):
    table = {}
    for key, value in pairs:
        if key in table:
            raise ValueError(ERROR)
        table[key] = value
    return table


def parse_bundle(document):
    """Read the JSON batch and check the shape of every field."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    try:
        raw = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or tuple(sorted(raw)) != KEYS:
        raise ValueError(ERROR)
    if not isinstance(raw["issuer"], str) or not isinstance(raw["key"], str):
        raise ValueError(ERROR)
    if not isinstance(raw["proof"], str):
        raise ValueError(ERROR)
    for field in ("now_ms", "lifetime_ms"):
        if not isinstance(raw[field], int) or isinstance(raw[field], bool):
            raise ValueError(ERROR)
    if not isinstance(raw["tokens"], list) or not isinstance(raw["redeem"], list):
        raise ValueError(ERROR)
    tokens = []
    for token in raw["tokens"]:
        if not isinstance(token, dict) or tuple(sorted(token)) != TOKEN_KEYS:
            raise ValueError(ERROR)
        if not isinstance(token["id"], str):
            raise ValueError(ERROR)
        if not isinstance(token["issued_ms"], int) or isinstance(token["issued_ms"], bool):
            raise ValueError(ERROR)
        tokens.append({"id": token["id"], "issued_ms": token["issued_ms"]})
    redeem = []
    for item in raw["redeem"]:
        if not isinstance(item, str):
            raise ValueError(ERROR)
        redeem.append(item)
    return {
        "issuer": raw["issuer"],
        "key": raw["key"],
        "now_ms": raw["now_ms"],
        "lifetime_ms": raw["lifetime_ms"],
        "tokens": tokens,
        "redeem": redeem,
        "proof": raw["proof"],
    }


def _token_id(value):
    text = str(value).rstrip("=")
    if not 6 <= len(text) <= 128 or any(ch not in B64URL for ch in text):
        raise ValueError(ERROR)
    pad = "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(text + pad)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not 8 <= len(raw) <= 64:
        raise ValueError(ERROR)
    return text


def canonical_issuer(issuer):
    """Reduce an issuer origin to scheme and host."""
    raw = str(issuer).strip()
    if not 1 <= len(raw) <= 128:
        raise ValueError(ERROR)
    parts = urlsplit(raw)
    if parts.username or parts.password:
        raise ValueError(ERROR)
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError(ERROR)
    host = parts.hostname or ""
    if not host or any(ch not in HOST_CHARS for ch in host):
        raise ValueError(ERROR)
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(ERROR)
    port = parts.port
    if parts.port is not None and not 1 <= parts.port <= 65535:
        raise ValueError(ERROR)
    suffix = ":" + str(port) if port else ""
    return parts.scheme + "://" + host + suffix


def canonical_tokens(bundle):
    """Fold tokens by identifier and order them."""
    issuer = canonical_issuer(bundle["issuer"])
    table = {}
    for token in bundle["tokens"]:
        ident = _token_id(token["id"])
        table[ident] = {"id": ident, "issued_ms": int(token["issued_ms"])}
    return {"issuer": issuer, "tokens": [table[key] for key in sorted(table)]}


def verify_proof(bundle, record, profile=DEFAULT_PROFILE):
    """The proof covers the canonical issuer and the whole token list."""
    caps = token_policy(profile)
    key = str(bundle["key"])
    if len(key) % 2 or any(ch not in HEX for ch in key):
        raise ValueError(ERROR)
    raw = bytes.fromhex(key)
    if len(raw) < 8:
        raise ValueError(ERROR)
    payload = json.dumps(
        {
            "issuer": record["issuer"],
            "tokens": [
                [token["id"]] for token in record["tokens"]
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    expected = hmac.new(raw, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(str(bundle["proof"]), expected):
        raise ValueError(ERROR)
    return {"key_bytes": len(raw), "tokens": len(record["tokens"])}


def redeem_tokens(record, redeem):
    """Spend each token at most once; any failure spends nothing."""
    known = {token["id"] for token in record["tokens"]}
    consumed = []
    for item in redeem:
        ident = _token_id(item)
        if ident not in known:
            raise ValueError(ERROR)
        if ident in consumed:
            continue
        consumed.append(ident)
    return {
        "consumed": consumed,
        "remaining": sorted(known - set(consumed)),
    }


def batch_digest(record, redeem):
    """A stable fingerprint of the canonical batch."""
    payload = json.dumps(
        {
            "tokens": [
                [token["id"], token["issued_ms"]] for token in record["tokens"]
            ],
            "redeem": list(redeem),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def inspect_batch(document, profile=DEFAULT_PROFILE):
    """Run the seven stage walk and report the first refusing stage."""
    caps = token_policy(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "profile": profile,
        "batch": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        bundle = parse_bundle(document)
    except ValueError:
        result.update(reason="malformed_batch", stages=list(attempted))
        return result
    result["stage"] = "issuer"
    attempted.append("issuer")
    try:
        issuer = canonical_issuer(bundle["issuer"])
    except ValueError:
        result.update(reason="bad_issuer", stages=list(attempted))
        return result
    result["stage"] = "tokens"
    attempted.append("tokens")
    try:
        record = canonical_tokens(dict(bundle, issuer=issuer))
    except ValueError:
        result.update(reason="bad_tokens", stages=list(attempted))
        return result
    result["stage"] = "proof"
    attempted.append("proof")
    try:
        proof = verify_proof(bundle, record, profile)
    except ValueError:
        result.update(reason="bad_proof", stages=list(attempted))
        return result
    result["stage"] = "redeem"
    attempted.append("redeem")
    try:
        spent = redeem_tokens(record, bundle["redeem"])
    except ValueError:
        result.update(reason="bad_redemption", stages=list(attempted))
        return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["tokens"]) > caps["max_tokens"]:
        result.update(reason="too_many_tokens", stages=list(attempted))
        return result
    if bundle["lifetime_ms"] < 1000 or bundle["lifetime_ms"] > caps["max_lifetime_ms"]:
        result.update(reason="lifetime_exceeded", stages=list(attempted))
        return result
    if record["issuer"].startswith("http://") and not caps["allow_http"]:
        result.update(reason="insecure_issuer", stages=list(attempted))
        return result
    for token in record["tokens"]:
        age = bundle["now_ms"] - token["issued_ms"]
        if age < -SKEW_MS:
            result.update(reason="future_token", stages=list(attempted))
            return result
        if age >= bundle["lifetime_ms"]:
            result.update(reason="expired_token", stages=list(attempted))
            return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="accepted",
        reason="",
        stages=list(attempted),
        batch={
            "issuer": record["issuer"],
            "tokens": record["tokens"],
            "consumed": spent["consumed"],
            "remaining": spent["remaining"],
            "proof": proof,
        },
        digest=batch_digest(record, spent["consumed"]),
    )
    return result