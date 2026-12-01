"""Kafka SASL/SCRAM-SHA-512 authentication.

The broker reads a SASL frame, parses the client first message, refuses replayed
nonces, applies its salt and iteration policy, derives the SCRAM key material,
binds the client final message to the server nonce, verifies the client proof and
only then publishes the server signature. The nonce is committed last.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from collections.abc import Mapping

HASH_NAME = "sha512"
KEY_LENGTH = 64
GS2_HEADER = "n,,"
CHANNEL_BINDING = "biws"
MIN_ITERATIONS = 4096
MAX_ITERATIONS = 65536


def _fail(reason):
    return {"ok": False, "reason": reason, "user": None, "server_final": None}


def _hmac(key, text):
    return hmac.new(bytes(key), text.encode("utf-8"), getattr(hashlib, HASH_NAME)).digest()


def parse_sasl_frame(data):
    """Split a length prefixed SASL frame and prove the length is exact."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("sasl frame must be bytes")
    if len(data) < 4:
        raise ValueError("sasl frame needs a four byte length prefix")
    length = int.from_bytes(data[:4], "big")
    if length != len(data) - 4:
        raise ValueError("sasl frame length does not match the payload")
    return {"length": length, "payload": bytes(data[4:])}


def _unescape(value):
    out = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "=":
            pair = value[index : index + 3]
            if pair == "=2C":
                out.append(",")
                index += 3
                continue
            if pair == "=3D":
                out.append("=")
                index += 3
                continue
            raise ValueError("invalid saslname escape")
        out.append(char)
        index += 1
    return "".join(out)


def parse_client_first(message):
    """Parse the SCRAM client first message including the gs2 header."""
    if not isinstance(message, str) or not message:
        raise ValueError("client first must be a non-empty string")
    if len(message) < 2 or message[1] != ",":
        raise ValueError("client first needs a gs2 flag")
    flag = message[0]
    if flag not in ("n", "y", "p"):
        raise ValueError("unsupported gs2 flag")
    authzid, comma, bare = message[2:].partition(",")
    if not comma:
        raise ValueError("client first needs a client first bare")
    if authzid and not authzid.startswith("a="):
        raise ValueError("only a= may appear in the gs2 header")
    fields = {}
    for token in bare.split(","):
        name, separator, value = token.partition("=")
        if not separator or not name:
            raise ValueError("client first bare needs name=value tokens")
        if name in fields:
            raise ValueError("duplicate client first field")
        fields[name] = value
    if "n" not in fields or "r" not in fields:
        raise ValueError("client first needs n= and r=")
    username = _unescape(fields["n"])
    if not username:
        raise ValueError("client first needs a username")
    nonce = fields["r"]
    if len(nonce) < 8:
        raise ValueError("client nonce is too short")
    for char in nonce:
        if not ("!" <= char <= "~") or char == ",":
            raise ValueError("client nonce must be printable ASCII without space or comma")
    return {
        "flag": flag,
        "authzid": authzid[2:] if authzid else "",
        "username": username,
        "nonce": nonce,
        "bare": bare,
    }


def parse_server_first(message):
    """Parse the server first message and decode its salt."""
    if not isinstance(message, str) or not message:
        raise ValueError("server first must be a non-empty string")
    fields = {}
    for token in message.split(","):
        name, separator, value = token.partition("=")
        if not separator or not name:
            raise ValueError("server first needs name=value tokens")
        if name in fields:
            raise ValueError("duplicate server first field")
        fields[name] = value
    for required in ("r", "s", "i"):
        if required not in fields:
            raise ValueError("server first is incomplete")
    try:
        salt = base64.b64decode(fields["s"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("server salt must be base64") from exc
    if not salt:
        raise ValueError("server salt must not be empty")
    if not fields["i"].isascii() or not fields["i"].isdigit():
        raise ValueError("iteration count must be digits")
    iterations = int(fields["i"])
    if iterations <= 0:
        raise ValueError("iteration count must be positive")
    return {"nonce": fields["r"], "salt": salt, "iterations": iterations}


def salted_password(password, salt, iterations):
    """PBKDF2 over the password with the server salt and iteration count."""
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("salt must be non-empty bytes")
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValueError("iteration count must be an integer")
    if iterations <= 0:
        raise ValueError("iteration count must be positive")
    return hashlib.pbkdf2_hmac(
        HASH_NAME, password.encode("utf-8"), bytes(salt), iterations, KEY_LENGTH
    )


def scram_materials(password, salt, iterations):
    """Derive the salted password and the three SCRAM keys."""
    salted = salted_password(password, salt, iterations)
    client_key = _hmac(salted, "Client Key")
    stored_key = getattr(hashlib, HASH_NAME)(client_key).digest()
    server_key = _hmac(salted, "Server Key")
    return {
        "salted": salted,
        "client_key": client_key,
        "stored_key": stored_key,
        "server_key": server_key,
    }


def _proof(materials, auth_message):
    stored_key = materials["stored_key"]
    client_key = materials["client_key"]
    signature = _hmac(stored_key, auth_message)
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    server_signature = _hmac(materials["server_key"], auth_message)
    return proof, server_signature


def build_client_final(materials, client_first_bare, server_first, nonce):
    """Build the client final message and the expected server signature."""
    if not isinstance(materials, Mapping):
        raise ValueError("materials must be a mapping")
    if not isinstance(client_first_bare, str) or not client_first_bare:
        raise ValueError("client first bare must be a non-empty string")
    if not isinstance(server_first, str) or not server_first:
        raise ValueError("server first must be a non-empty string")
    if not isinstance(nonce, str) or not nonce:
        raise ValueError("nonce must be a non-empty string")
    without_proof = f"c={CHANNEL_BINDING},r={nonce}"
    auth_message = f"{client_first_bare},{server_first},{without_proof}"
    proof, server_signature = _proof(materials, auth_message)
    return {
        "message": f"{without_proof},p={base64.b64encode(proof).decode('ascii')}",
        "auth_message": auth_message,
        "server_signature": server_signature,
    }


def parse_client_final(message, expected_nonce):
    """Parse the client final message and bind it to the server nonce."""
    if not isinstance(message, str) or not message:
        raise ValueError("client final must be a non-empty string")
    if not isinstance(expected_nonce, str) or not expected_nonce:
        raise ValueError("expected nonce must be a non-empty string")
    fields = {}
    for token in message.split(","):
        name, separator, value = token.partition("=")
        if not separator or not name:
            raise ValueError("client final needs name=value tokens")
        if name in fields:
            raise ValueError("duplicate client final field")
        fields[name] = value
    for required in ("c", "r", "p"):
        if required not in fields:
            raise ValueError("client final is incomplete")
    if fields["c"] != CHANNEL_BINDING:
        raise ValueError("client final channel binding must be biws")
    if fields["r"] != expected_nonce:
        raise ValueError("client final nonce does not match the server nonce")
    try:
        proof = base64.b64decode(fields["p"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("client proof must be base64") from exc
    if not proof:
        raise ValueError("client proof must not be empty")
    return {
        "nonce": fields["r"],
        "proof": proof,
        "without_proof": f"c={fields['c']},r={fields['r']}",
    }


def authenticate(frame, config, state):
    """Run the SCRAM server pipeline for one SASL exchange."""
    if not isinstance(frame, Mapping) or not isinstance(config, Mapping):
        raise ValueError("frame and config must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    users = config.get("users")
    salt = config.get("salt")
    iterations = config.get("iterations")
    suffix = config.get("server_nonce_suffix", "-server")
    minimum = config.get("min_iterations", MIN_ITERATIONS)
    maximum = config.get("max_iterations", MAX_ITERATIONS)
    if not isinstance(users, Mapping) or not users:
        raise ValueError("config needs a user table")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("config needs non-empty salt bytes")
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise ValueError("config needs an integer iteration count")
    if not isinstance(suffix, str) or not suffix:
        raise ValueError("config needs a nonce suffix")
    if not isinstance(minimum, int) or not isinstance(maximum, int) or minimum > maximum:
        raise ValueError("iteration policy bounds are invalid")
    used = state.setdefault("nonces", [])
    if not isinstance(used, list):
        raise ValueError("state nonces must be a list")

    try:
        sasl = parse_sasl_frame(frame.get("sasl"))
    except ValueError:
        return _fail("frame")
    try:
        client = parse_client_first(sasl["payload"].decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return _fail("client_first")
    username = client["username"]
    if username not in users:
        return _fail("user")
    if client["nonce"] in used:
        return _fail("nonce")
    if not isinstance(minimum, int) or not isinstance(maximum, int):
        raise ValueError("iteration policy bounds are invalid")
    if not minimum <= iterations <= maximum:
        return _fail("iterations")

    server_nonce = client["nonce"] + suffix
    server_first = (
        f"r={server_nonce},s={base64.b64encode(bytes(salt)).decode('ascii')}"
        f",i={iterations}"
    )
    try:
        parsed_server = parse_server_first(server_first)
    except ValueError:
        return _fail("iterations")
    if parsed_server["nonce"] != server_nonce:
        return _fail("nonce")

    materials = scram_materials(users[username], parsed_server["salt"], iterations)
    try:
        raw_final = frame.get("client_final")
        if not isinstance(raw_final, (bytes, bytearray)):
            raise ValueError("client final must be bytes")
        final = parse_client_final(bytes(raw_final).decode("ascii"), server_nonce)
    except (ValueError, UnicodeDecodeError):
        return _fail("client_final")

    auth_message = f"{client['bare']},{server_first},{final['without_proof']}"
    expected_proof, server_signature = _proof(materials, auth_message)
    if not hmac.compare_digest(expected_proof, final["proof"]):
        return _fail("proof")
    used.append(client["nonce"])
    return {
        "ok": True,
        "reason": None,
        "user": username,
        "server_final": "v=" + base64.b64encode(server_signature).decode("ascii"),
    }