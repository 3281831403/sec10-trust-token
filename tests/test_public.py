"""Public smoke tests for trust token batches."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from trusttoken import (
    STAGES,
    batch_digest,
    canonical_issuer,
    canonical_tokens,
    inspect_batch,
    parse_bundle,
    redeem_tokens,
    token_policy,
    verify_proof,
)

KEY = "ab" * 16
NOW = 1_800_000_000_000
LIFE = 60000
ISS = "https://issuer.example"


def token_id(seed, size=16):
    return base64.urlsafe_b64encode(bytes([seed]) * size).decode("ascii").rstrip("=")


TOK_A = token_id(1)
TOK_B = token_id(2)
TOK_C = token_id(3)


def proof_for(tokens, issuer=ISS, key=KEY):
    payload = json.dumps(
        {"issuer": issuer, "tokens": [[ident, stamp] for ident, stamp in sorted(tokens)]},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(bytes.fromhex(key), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def bundle(tokens, redeem=(), issuer=ISS, key=KEY, now=NOW, life=LIFE, proof=None):
    if proof is None:
        proof = proof_for(tokens, issuer, key)
    return json.dumps(
        {
            "issuer": issuer,
            "key": key,
            "now_ms": now,
            "lifetime_ms": life,
            "tokens": [{"id": ident, "issued_ms": stamp} for ident, stamp in tokens],
            "redeem": list(redeem),
            "proof": proof,
        },
        sort_keys=True,
    )


def test_policy_caps_follow_the_profile() -> None:
    web = token_policy()
    assert web["profile"] == "web"
    assert (web["max_tokens"], web["max_lifetime_ms"], web["min_key_bytes"]) == (4, 60000, 16)
    assert web["allow_http"] is False
    batch = token_policy("batch")
    assert (batch["max_tokens"], batch["max_lifetime_ms"]) == (8, 300000)
    assert batch["min_key_bytes"] == 32
    lab = token_policy("lab")
    assert lab["max_lifetime_ms"] == 900000
    assert lab["allow_http"] is True
    for bad in ("WEB", "", "mesh"):
        with pytest.raises(ValueError):
            token_policy(bad)


def test_batch_shape_is_checked() -> None:
    parsed = parse_bundle(bundle([(TOK_A, NOW - 1000)]))
    assert parsed["issuer"] == ISS
    assert parsed["tokens"] == [{"id": TOK_A, "issued_ms": NOW - 1000}]
    duplicate = (
        '{"issuer": "https://a.example", "issuer": "https://b.example",'
        ' "key": "ab", "now_ms": 1, "lifetime_ms": 1000, "tokens": [],'
        ' "redeem": [], "proof": "00"}'
    )
    with pytest.raises(ValueError):
        parse_bundle(duplicate)
    for bad in (
        '{"issuer": "https://a.example"}',
        '{"issuer": "https://a.example", "key": "ab", "now_ms": true, "lifetime_ms": 1000,'
        ' "tokens": [], "redeem": [], "proof": "00"}',
        '{"issuer": "https://a.example", "key": "ab", "now_ms": 1, "lifetime_ms": 1000,'
        ' "tokens": [{"id": "abc"}], "redeem": [], "proof": "00"}',
        '{"issuer": "https://a.example", "key": "ab", "now_ms": 1, "lifetime_ms": 1000,'
        ' "tokens": [], "redeem": [], "proof": "00", "extra": 1}',
        "not json",
    ):
        with pytest.raises(ValueError):
            parse_bundle(bad)


def test_issuer_origins_are_canonicalised() -> None:
    assert canonical_issuer("HTTPS://Issuer.Example:443/") == "https://issuer.example"
    assert canonical_issuer("https://issuer.example:8443") == "https://issuer.example:8443"
    assert canonical_issuer("http://issuer.example:80") == "http://issuer.example"
    for bad in (
        "ftp://issuer.example",
        "https://user@issuer.example",
        "https://issuer.example/path",
        "https://issuer.example?x=1",
        "https://issuer.example#f",
        "https://",
        "issuer.example",
    ):
        with pytest.raises(ValueError):
            canonical_issuer(bad)
    refused = inspect_batch(bundle([(TOK_A, NOW - 1)], issuer="ftp://issuer.example"))
    assert refused["stage"] == "issuer"
    assert refused["reason"] == "bad_issuer"
    assert refused["stages"] == ["parse", "issuer"]


def test_token_ids_and_proofs_are_normalised() -> None:
    plain = canonical_tokens(parse_bundle(bundle([(TOK_A, NOW - 1)])))
    assert plain["tokens"] == [{"id": TOK_A, "issued_ms": NOW - 1}]
    assert plain["issuer"] == ISS
    padded = TOK_A + "=="
    padded_bundle = bundle([(TOK_A, NOW - 1)], proof=proof_for([(TOK_A, NOW - 1)]))
    padded_bundle = padded_bundle.replace(TOK_A, padded)
    assert inspect_batch(padded_bundle)["state"] == "accepted"
    doubled = bundle([(TOK_A, NOW - 1)])
    doubled = doubled.replace(
        '"id": "' + TOK_A + '"',
        '"id": "' + TOK_A + '", "issued_ms": ' + str(NOW - 1) + '}, {"id": "' + TOK_A,
    )
    with pytest.raises(ValueError):
        canonical_tokens(parse_bundle(doubled))
    tampered = bundle([(TOK_A, NOW - 2)], proof=proof_for([(TOK_A, NOW - 2)]))
    tampered = tampered.replace('"issued_ms": ' + str(NOW - 2), '"issued_ms": ' + str(NOW - 1))
    assert inspect_batch(tampered)["reason"] == "bad_proof"
    short_key = "ab" * 8
    body = bundle([(TOK_A, NOW - 1)], key=short_key)
    assert inspect_batch(body)["reason"] == "bad_proof"
    assert inspect_batch(bundle([(TOK_A, NOW - 1)]))["state"] == "accepted"


def test_redemption_spends_each_token_once() -> None:
    body = bundle([(TOK_A, NOW - 1), (TOK_B, NOW - 1)], redeem=[TOK_A])
    loaded = inspect_batch(body)
    assert loaded["state"] == "accepted"
    assert loaded["stages"] == STAGES
    assert loaded["batch"]["consumed"] == [TOK_A]
    assert loaded["batch"]["remaining"] == [TOK_B]
    assert loaded["digest"] and len(loaded["digest"]) == 64
    twice = bundle([(TOK_A, NOW - 1), (TOK_B, NOW - 1)], redeem=[TOK_A, TOK_A])
    refused = inspect_batch(twice)
    assert refused["stage"] == "redeem"
    assert refused["reason"] == "bad_redemption"
    assert refused["stages"] == ["parse", "issuer", "tokens", "proof", "redeem"]
    assert refused["batch"] is None and refused["digest"] is None
    unknown = bundle([(TOK_A, NOW - 1)], redeem=[TOK_C])
    assert inspect_batch(unknown)["reason"] == "bad_redemption"
    record = canonical_tokens(parse_bundle(bundle([(TOK_A, NOW - 1)])))
    assert redeem_tokens(record, [])["remaining"] == [TOK_A]
    with pytest.raises(ValueError):
        redeem_tokens(record, [TOK_A, TOK_A])