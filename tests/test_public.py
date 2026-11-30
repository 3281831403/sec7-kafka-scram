"""Public smoke tests for the Kafka SCRAM-SHA-512 server pipeline."""

from __future__ import annotations

import base64
import hashlib
import hmac

import pytest

from kafkascram import (
    build_client_final,
    parse_client_first,
    parse_sasl_frame,
    parse_server_first,
    salted_password,
    scram_materials,
)

SALT = b"\x01\x02\x03\x04\x05\x06\x07\x08"
NONCE = "abcdefgh1234"
SUFFIX = "-server"
PASSWORD = "pencil"
ITERATIONS = 4096


def reference(password, salt, iterations, client_bare, server_first, nonce):
    salted = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, iterations, 64)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha512).digest()
    stored = hashlib.sha512(client_key).digest()
    auth = f"{client_bare},{server_first},c=biws,r={nonce}".encode()
    signature = hmac.new(stored, auth, hashlib.sha512).digest()
    proof = bytes(left ^ right for left, right in zip(client_key, signature))
    server_key = hmac.new(salted, b"Server Key", hashlib.sha512).digest()
    return {
        "message": f"c=biws,r={nonce},p={base64.b64encode(proof).decode('ascii')}",
        "server_signature": hmac.new(server_key, auth, hashlib.sha512).digest(),
    }


def test_frame_length_must_be_exact():
    payload = b"n,,n=alice,r=abcdefgh"
    framed = len(payload).to_bytes(4, "big") + payload

    assert parse_sasl_frame(framed)["payload"] == payload
    with pytest.raises(ValueError):
        parse_sasl_frame(framed + b"x")
    with pytest.raises(ValueError):
        parse_sasl_frame(b"\x00\x00")


def test_username_is_unescaped_from_saslname():
    parsed = parse_client_first("n,,n=ali=3Dce=2Cbob,r=abcdefgh12")

    assert parsed["username"] == "ali=ce,bob"
    assert parsed["bare"] == "n=ali=3Dce=2Cbob,r=abcdefgh12"


def test_client_nonce_needs_eight_printable_characters():
    with pytest.raises(ValueError):
        parse_client_first("n,,n=alice,r=short")
    with pytest.raises(ValueError):
        parse_client_first("n,,n=alice,r=has space")

    assert parse_client_first("n,,n=alice,r=abcdefgh")["nonce"] == "abcdefgh"


def test_server_salt_is_strictly_base64():
    assert parse_server_first("r=abc,s=c2FsdA==,i=4096") == {
        "nonce": "abc",
        "salt": b"salt",
        "iterations": 4096,
    }
    with pytest.raises(ValueError):
        parse_server_first("r=abc,s=c2Fs!dA==,i=4096")


def test_client_final_matches_the_reference_construction():
    materials = scram_materials(PASSWORD, SALT, ITERATIONS)
    server_first = (
        f"r={NONCE}{SUFFIX},s={base64.b64encode(SALT).decode('ascii')},i={ITERATIONS}"
    )
    bare = f"n=alice,r={NONCE}"
    result = build_client_final(materials, bare, server_first, NONCE + SUFFIX)
    expected = reference(PASSWORD, SALT, ITERATIONS, bare, server_first, NONCE + SUFFIX)

    assert len(salted_password(PASSWORD, SALT, ITERATIONS)) == 64
    assert result["auth_message"] == (
        f"{bare},{server_first},c=biws,r={NONCE}{SUFFIX}"
    )
    assert result["message"] == expected["message"]
    assert result["server_signature"] == expected["server_signature"]