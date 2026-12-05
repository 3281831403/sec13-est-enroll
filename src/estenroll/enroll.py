"""EST enrollment: request binding, authorization, CSR, transport and issuance."""

from __future__ import annotations

import base64
import binascii
import hashlib

ERROR = "invalid est enrollment"
STAGES = ("request", "auth", "csr", "transport", "response", "issued")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MODES = ("basic", "tls-client")
KEY_USAGES = ("digitalSignature", "keyEncipherment")
B64 = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
HEX = frozenset("0123456789abcdef")
MIME = "application/pkcs7-mime"
MAX_NAME = 253
MAX_LABEL = 63
MAX_SAN = 4
MAX_BODY = 4096


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME + 2).lower()
    if not text or len(text) > MAX_NAME or "." not in text:
        raise ValueError(ERROR)
    for label in text.split("."):
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the enrollment budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "modes": list(MODES),
        "key_usages": list(KEY_USAGES),
        "max_san": MAX_SAN,
        "content_type": MIME,
    }


def decode_body(text):
    """Decode the canonical base64 body of an enrollment response."""
    body = _text(text, MAX_BODY, 4)
    if len(body) % 4 != 0:
        raise ValueError(ERROR)
    if any(char not in B64 for char in body):
        raise ValueError(ERROR)
    stripped = body.rstrip("=")
    if "=" in stripped or len(body) - len(stripped) > 2:
        raise ValueError(ERROR)
    raw = base64.b64decode(body, validate=True)
    if len(raw) != 32:
        raise ValueError(ERROR)
    return raw.hex()


def parse_request(document):
    """Validate one enrollment request and fold its names."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"subject", "san", "key_usage", "csr", "not_before", "not_after"}:
        raise ValueError(ERROR)
    subject = _name(document["subject"])
    raw_san = document["san"]
    if not isinstance(raw_san, list) or len(raw_san) > MAX_SAN:
        raise ValueError(ERROR)
    san = []
    for item in raw_san:
        name = _name(item)
        if name in san:
            raise ValueError(ERROR)
        san.append(name)
    key_usage = _text(document["key_usage"], 32)
    if key_usage not in KEY_USAGES:
        raise ValueError(ERROR)
    csr = _hex(document["csr"], 64)
    not_before = _count(document["not_before"], 0, 10**10)
    not_after = _count(document["not_after"], 0, 10**10)
    if not_after <= not_before:
        raise ValueError(ERROR)
    return {
        "state": "request",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "subject": subject,
        "san": san,
        "key_usage": key_usage,
        "csr": csr,
        "not_before": not_before,
        "not_after": not_after,
        "mode": "",
        "cert_digest": "",
    }


def authorize(state, headers, policy=DEFAULT_POLICY):
    """Check the enrollment credential for the configured policy."""
    if state.get("state") != "request":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(headers, dict) or set(headers) != {"mode", "credential", "client_cert"}:
        raise ValueError(ERROR)
    mode = headers["mode"]
    if mode not in MODES:
        raise ValueError(ERROR)
    if policy == "strict" and mode != "tls-client":
        raise ValueError(ERROR)
    credential = headers["credential"]
    if not isinstance(credential, str) or not credential.isascii():
        raise ValueError(ERROR)
    if mode == "basic":
        if not credential.startswith("Basic "):
            raise ValueError(ERROR)
        secret = credential[6:]
        if not 16 <= len(secret) <= 200:
            raise ValueError(ERROR)
        if headers["client_cert"] != "":
            raise ValueError(ERROR)
    else:
        if credential != "":
            raise ValueError(ERROR)
        client_cert = _hex(headers["client_cert"], 64)
        expected = hashlib.sha256(
            (state["subject"] + "|" + state["csr"]).encode("ascii")
        ).hexdigest()
        if client_cert != expected:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "authorized"
    out["stage"] = "auth"
    out["stages"] = list(STAGES[:2])
    out["mode"] = mode
    return out


def _csr_signature(state):
    material = (
        "csr|"
        + state["subject"]
        + "|"
        + ",".join(state["san"])
        + "|"
        + state["key_usage"]
        + "|"
        + state["csr"]
    ).encode("ascii")
    return hashlib.sha256(material).hexdigest()


def verify_csr(state, csr):
    """Check the CSR against the request that was approved."""
    if state.get("state") != "authorized":
        return state
    if not isinstance(csr, dict) or set(csr) != {"subject", "san", "key_usage", "signature"}:
        raise ValueError(ERROR)
    signature = _hex(csr["signature"], 64)
    subject = _text(csr["subject"], MAX_NAME)
    if subject != state["subject"]:
        raise ValueError(ERROR)
    san = csr["san"]
    if not isinstance(san, list) or len(san) != len(state["san"]):
        raise ValueError(ERROR)
    for item in san:
        if not isinstance(item, str):
            raise ValueError(ERROR)
    if san != state["san"]:
        raise ValueError(ERROR)
    if csr["key_usage"] != state["key_usage"]:
        raise ValueError(ERROR)
    if signature != _csr_signature(state):
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "csr"
    out["stage"] = "csr"
    out["stages"] = list(STAGES[:3])
    return out


def transport(state, response):
    """Check the enrollment response envelope and decode its body."""
    if state.get("state") != "csr":
        return state
    if not isinstance(response, dict) or set(response) != {
        "status",
        "content_type",
        "body",
        "retry_after",
    }:
        raise ValueError(ERROR)
    if _count(response["status"], 100, 599) != 200:
        raise ValueError(ERROR)
    if not isinstance(response["content_type"], str) or response["content_type"] != MIME:
        raise ValueError(ERROR)
    if response["retry_after"] is not None:
        raise ValueError(ERROR)
    digest = decode_body(response["body"])
    if len(digest) != 64:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "transport"
    out["stage"] = "transport"
    out["stages"] = list(STAGES[:4])
    out["cert_digest"] = digest
    return out


def accept(state, cert, now=0):
    """Check the issued certificate against the request window."""
    if state.get("state") != "transport":
        return state
    if not isinstance(cert, dict) or set(cert) != {
        "digest",
        "subject",
        "not_before",
        "not_after",
    }:
        raise ValueError(ERROR)
    digest = _hex(cert["digest"], 64)
    if digest != state["cert_digest"]:
        raise ValueError(ERROR)
    subject = _text(cert["subject"], MAX_NAME)
    if subject != state["subject"]:
        raise ValueError(ERROR)
    not_before = _count(cert["not_before"], 0, 10**10)
    not_after = _count(cert["not_after"], 0, 10**10)
    if not_after <= not_before:
        raise ValueError(ERROR)
    now = _count(now, 0, 10**10)
    if not_before < state["not_before"] or not_after > state["not_after"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "response"
    out["stage"] = "response"
    out["stages"] = list(STAGES[:5])
    out["not_before"] = not_before
    out["not_after"] = not_after
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "subject": "",
        "san": [],
        "key_usage": "",
        "cert_digest": "",
        "mode": "",
        "not_before": 0,
        "not_after": 0,
    }


def run_enrollment(document, headers, csr, response, cert, policy=DEFAULT_POLICY, now=0):
    """Walk request, auth, csr, transport, response and issuance."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_request(document)
    except ValueError:
        return _reject("request", "malformed_request")
    try:
        authorized = authorize(parsed, headers, policy)
    except ValueError:
        return _reject("auth", "authentication_failed")
    try:
        checked = verify_csr(authorized, csr)
    except ValueError:
        return _reject("csr", "csr_mismatch")
    try:
        delivered = transport(checked, response)
    except ValueError:
        return _reject("transport", "response_envelope")
    try:
        issued = accept(delivered, cert, now)
    except ValueError:
        return _reject("response", "certificate_mismatch")
    return {
        "state": "issued",
        "stage": "issued",
        "reason": "",
        "stages": list(STAGES),
        "subject": issued["subject"],
        "san": list(issued["san"]),
        "key_usage": issued["key_usage"],
        "cert_digest": issued["cert_digest"],
        "mode": issued["mode"],
        "not_before": issued["not_before"],
        "not_after": issued["not_after"],
        "policy": policy,
    }
