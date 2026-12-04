"""Trust token batch inspection.

A batch is a JSON text holding exactly seven top level keys: issuer origin,
hexadecimal key, current time, lifetime, token list, redemption list and
proof.  Every token carries a padding-stripped base64url identifier (decoding
to 8..64 bytes) and the millisecond it was issued at.

Inspection walks parse, issuer, tokens, proof, redeem, policy and settle.
The first refusing stage ends the walk: a refused result reports the stage it
stopped at and carries neither a batch nor a digest.  Every check is pure, so
inspecting the same text twice yields the identical result and fingerprint.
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
B64URL_CHARS = set(B64URL)
HEX = "0123456789abcdefABCDEF"
HEX_CHARS = set(HEX)
HOST_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-"
HOST_CHARS_SET = set(HOST_CHARS)

# The seven and only seven top level keys, in sorted order.
KEYS = ("issuer", "key", "lifetime_ms", "now_ms", "proof", "redeem", "tokens")
TOKEN_KEYS = ("id", "issued_ms")

SKEW_MS = 5000
MIN_ID_BYTES = 8
MAX_ID_BYTES = 64
DEFAULT_PORTS = {"http": 80, "https": 443}

# Each profile fixes the token count cap, the lifetime upper bound, the key
# byte floor and whether plaintext http issuers are accepted.
PROFILES = {
    "web": {
        "max_tokens": 4,
        "max_lifetime_ms": 60_000,
        "min_key_bytes": 16,
        "allow_http": False,
    },
    "batch": {
        "max_tokens": 8,
        "max_lifetime_ms": 300_000,
        "min_key_bytes": 32,
        "allow_http": False,
    },
    "lab": {
        "max_tokens": 16,
        "max_lifetime_ms": 900_000,
        "min_key_bytes": 16,
        "allow_http": True,
    },
}
DEFAULT_PROFILE = "web"


def token_policy(profile=DEFAULT_PROFILE):
    """Return the caps that a batch inspected under this profile obeys."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_tokens": entry["max_tokens"],
        "max_lifetime_ms": entry["max_lifetime_ms"],
        "min_key_bytes": entry["min_key_bytes"],
        "allow_http": entry["allow_http"],
    }


def _pairs(pairs):
    """object_pairs_hook that treats any repeated JSON key as corruption."""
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
        # The pairs hook rejects duplicate keys at every object level, so a
        # name appearing twice can never silently overwrite the first value.
        raw = json.loads(text, object_pairs_hook=_pairs)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(raw, dict) or tuple(sorted(raw)) != KEYS:
        raise ValueError(ERROR)
    if not isinstance(raw["issuer"], str) or not isinstance(raw["key"], str):
        raise ValueError(ERROR)
    if not isinstance(raw["proof"], str):
        raise ValueError(ERROR)
    # bool is a subclass of int: a boolean timestamp is not an integer moment.
    for field in ("now_ms", "lifetime_ms"):
        value = raw[field]
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(ERROR)
    if not isinstance(raw["tokens"], list) or not isinstance(raw["redeem"], list):
        raise ValueError(ERROR)
    tokens = []
    for token in raw["tokens"]:
        if not isinstance(token, dict) or tuple(sorted(token)) != TOKEN_KEYS:
            raise ValueError(ERROR)
        if not isinstance(token["id"], str):
            raise ValueError(ERROR)
        issued = token["issued_ms"]
        if not isinstance(issued, int) or isinstance(issued, bool):
            raise ValueError(ERROR)
        tokens.append({"id": token["id"], "issued_ms": issued})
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
    """Normalise a token identifier to its canonical unpadded base64url form.

    The identifier is padding-stripped base64url and decodes to 8..64 bytes.
    A trailing '=' padding is tolerated so padded and unpadded spellings of the
    same bytes collapse to one canonical string; the canonical re-encoding is
    also the byte identity used for duplicate detection.
    """
    if not isinstance(value, str):
        raise ValueError(ERROR)
    text = value.rstrip("=")
    if not text or any(ch not in B64URL_CHARS for ch in text):
        raise ValueError(ERROR)
    # Padding-stripped base64url of 8..64 bytes is exactly 11..86 chars.
    if not (11 <= len(text) <= 86):
        raise ValueError(ERROR)
    padding = "=" * (-len(text) % 4)
    try:
        raw_id = base64.urlsafe_b64decode(text + padding)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not MIN_ID_BYTES <= len(raw_id) <= MAX_ID_BYTES:
        raise ValueError(ERROR)
    return base64.urlsafe_b64encode(raw_id).decode("ascii").rstrip("=")


def canonical_issuer(issuer):
    """Reduce an issuer string to its canonical scheme-and-host origin."""
    if not isinstance(issuer, str):
        raise ValueError(ERROR)
    raw = issuer.strip()
    if not raw:
        raise ValueError(ERROR)
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    # Only the two web schemes are allowed at this stage; profile policy later
    # decides whether plain http is acceptable for the chosen tier.
    scheme = parts.scheme
    if scheme not in DEFAULT_PORTS:
        raise ValueError(ERROR)
    # User information (user[:password]@) is forbidden.
    if parts.username is not None or parts.password is not None:
        raise ValueError(ERROR)
    # No query string, fragment or path beyond the root slash.
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise ValueError(ERROR)
    host = parts.hostname
    if not host or any(ch not in HOST_CHARS_SET for ch in host):
        raise ValueError(ERROR)
    if host.startswith(".") or host.endswith(".") or ".." in host:
        raise ValueError(ERROR)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    # The default port of the scheme is not part of the canonical origin.
    if port is not None and port == DEFAULT_PORTS[scheme]:
        port = None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(ERROR)
    return scheme + "://" + host + ((":" + str(port)) if port is not None else "")


def canonical_tokens(bundle):
    """Validate, normalise and order the token list by identifier ascending."""
    issuer = canonical_issuer(bundle["issuer"])
    table = {}
    for token in bundle["tokens"]:
        ident = _token_id(token["id"])
        # Byte-identical identifiers (including equivalent encodings) are the
        # same token; any repeat rejects the whole batch.
        if ident in table:
            raise ValueError(ERROR)
        table[ident] = {"id": ident, "issued_ms": int(token["issued_ms"])}
    return {"issuer": issuer, "tokens": [table[key] for key in sorted(table)]}


def _canonical_proof_payload(record):
    """Compact JSON covered by the proof: canonical issuer + sorted tokens.

    Tokens are ordered by identifier ascending and each pair carries the
    identifier together with its issue moment, so tampering with issued_ms
    invalidates the proof.
    """
    return json.dumps(
        {
            "issuer": record["issuer"],
            "tokens": [
                [token["id"], token["issued_ms"]] for token in record["tokens"]
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def verify_proof(bundle, record, profile=DEFAULT_PROFILE):
    """Verify the hex-keyed HMAC over the canonical proof payload."""
    caps = token_policy(profile)
    key_text = bundle["key"]
    if not isinstance(key_text, str) or len(key_text) % 2 == 1 or any(
        ch not in HEX_CHARS for ch in key_text
    ):
        raise ValueError(ERROR)
    try:
        key = bytes.fromhex(key_text)
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if len(key) < caps["min_key_bytes"]:
        raise ValueError(ERROR)
    payload = _canonical_proof_payload(record).encode("utf-8")
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
    provided = str(bundle["proof"])
    # Hex digests are compared case-insensitively; compare_digest is constant
    # time and a length/alphabet mismatch simply yields a failed comparison.
    if not hmac.compare_digest(provided.lower(), expected):
        raise ValueError(ERROR)
    return {"key_bytes": len(key), "tokens": len(record["tokens"])}


def redeem_tokens(record, redeem):
    """Consume redeem entries in list order, each token at most once.

    Unknown identifiers and repeated consumption raise; the function builds
    its result locally and only returns after the whole list is accepted, so a
    failure leaves no consumption behind.
    """
    known = {token["id"] for token in record["tokens"]}
    consumed = []
    seen = set()
    for item in redeem:
        ident = _token_id(item)
        if ident not in known:
            raise ValueError(ERROR)
        if ident in seen:
            raise ValueError(ERROR)
        seen.add(ident)
        consumed.append(ident)
    return {
        "consumed": consumed,
        "remaining": sorted(known - seen),
    }


def batch_digest(record, redeem):
    """A stable sha256 fingerprint of the canonical batch contents."""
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
    if bundle["lifetime_ms"] > caps["max_lifetime_ms"]:
        result.update(reason="lifetime_exceeded", stages=list(attempted))
        return result
    if record["issuer"].startswith("http://") and not caps["allow_http"]:
        result.update(reason="insecure_issuer", stages=list(attempted))
        return result
    for token in record["tokens"]:
        age = bundle["now_ms"] - token["issued_ms"]
        # More than five seconds ahead of the batch moment is a future token;
        # exactly five seconds of skew is still inside the allowed window.
        if age < -SKEW_MS:
            result.update(reason="future_token", stages=list(attempted))
            return result
        # Age equal to the validity window already means expired.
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
