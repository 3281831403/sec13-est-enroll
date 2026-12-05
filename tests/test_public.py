"""Public smoke tests for EST enrollment."""

from __future__ import annotations

import base64
import hashlib

import pytest

from estenroll import (
    STAGES,
    accept,
    authorize,
    decode_body,
    parse_request,
    profile,
    run_enrollment,
    transport,
    verify_csr,
)

NOW = 1_700_000_000
END = NOW + 3600
SUBJECT = "device-4.example.com"
SAN = [SUBJECT, "alt-4.example.com"]
CSR = hashlib.sha256(b"csr-4").hexdigest()
CERT_BYTES = hashlib.sha256(b"issued-certificate-4").digest()
BODY = base64.b64encode(CERT_BYTES).decode("ascii")
MIME = "application/pkcs7-mime"


def request(subject=SUBJECT, san=None, key_usage="digitalSignature", csr=CSR, not_before=NOW - 60, not_after=END):
    return {
        "subject": subject,
        "san": list(SAN if san is None else san),
        "key_usage": key_usage,
        "csr": csr,
        "not_before": not_before,
        "not_after": not_after,
    }


def csr_document(subject=SUBJECT, san=None, key_usage="digitalSignature", signature=None, csr=CSR):
    names = list(SAN if san is None else san)
    if signature is None:
        material = "csr|" + SUBJECT + "|" + ",".join(SAN) + "|" + "digitalSignature" + "|" + CSR
        signature = hashlib.sha256(material.encode("ascii")).hexdigest()
    return {"subject": subject, "san": names, "key_usage": key_usage, "signature": signature}


def headers(mode="tls-client", client_cert=None):
    if client_cert is None:
        client_cert = "" if mode == "basic" else hashlib.sha256((SUBJECT + "|" + CSR).encode("ascii")).hexdigest()
    credential = "Basic " + "u" * 20 if mode == "basic" else ""
    return {"mode": mode, "credential": credential, "client_cert": client_cert}


def response(body=None, content_type=MIME, status=200, retry_after=None):
    return {
        "status": status,
        "content_type": content_type,
        "body": BODY if body is None else body,
        "retry_after": retry_after,
    }


def certificate(digest=None, subject=SUBJECT, not_before=NOW, not_after=END):
    return {
        "digest": CERT_BYTES.hex() if digest is None else digest,
        "subject": subject,
        "not_before": not_before,
        "not_after": not_after,
    }


def test_profile_and_request_shape():
    assert profile()["stages"] == list(STAGES)
    assert profile()["max_san"] == 4 and profile()["content_type"] == MIME
    parsed = parse_request(request())
    assert parsed["state"] == "request" and parsed["stages"] == ["request"]
    assert parsed["subject"] == SUBJECT and parsed["san"] == SAN
    with pytest.raises(ValueError):
        parse_request(dict(request(), extra=1))
    with pytest.raises(ValueError):
        parse_request(request(san=[SUBJECT, SUBJECT]))
    with pytest.raises(ValueError):
        parse_request(request(san=["bad_name.example.com"]))
    with pytest.raises(ValueError):
        parse_request(request(key_usage="contentCommitment"))
    with pytest.raises(ValueError):
        parse_request(request(not_after=NOW - 60))
    with pytest.raises(ValueError):
        profile("loose")


def test_body_must_be_canonical_base64():
    assert decode_body(BODY) == CERT_BYTES.hex()
    assert len(decode_body(BODY)) == 64
    with pytest.raises(ValueError):
        decode_body(BODY.rstrip("="))
    with pytest.raises(ValueError):
        decode_body(BODY[:20] + " " + BODY[20:])
    with pytest.raises(ValueError):
        decode_body("ab-_")
    with pytest.raises(ValueError):
        decode_body("")


def test_authorization_modes():
    parsed = parse_request(request())
    authorized = authorize(parsed, headers(), "strict")
    assert authorized["state"] == "authorized" and authorized["stages"] == list(STAGES[:2])
    assert authorized["mode"] == "tls-client"
    with pytest.raises(ValueError):
        authorize(parsed, headers(mode="basic"), "strict")
    basic = authorize(parsed, headers(mode="basic"), "relaxed")
    assert basic["mode"] == "basic"
    with pytest.raises(ValueError):
        authorize(parsed, headers(mode="basic", client_cert="0" * 64), "relaxed")
    shouty = dict(headers(mode="basic"), credential="basic " + "u" * 20)
    with pytest.raises(ValueError):
        authorize(parsed, shouty, "relaxed")
    with pytest.raises(ValueError):
        authorize(parsed, headers(client_cert="0" * 64), "strict")
    with pytest.raises(ValueError):
        authorize(parsed, headers(mode="bearer"), "relaxed")


def test_csr_binding():
    state = authorize(parse_request(request()), headers(), "strict")
    checked = verify_csr(state, csr_document())
    assert checked["state"] == "csr" and checked["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        verify_csr(state, csr_document(subject=SUBJECT.upper()))
    with pytest.raises(ValueError):
        verify_csr(state, csr_document(san=list(reversed(SAN))))
    with pytest.raises(ValueError):
        verify_csr(state, csr_document(key_usage="keyEncipherment"))
    with pytest.raises(ValueError):
        verify_csr(state, csr_document(signature="0" * 64))
    with pytest.raises(ValueError):
        verify_csr(state, dict(csr_document(), extra="x"))


def test_transport_and_issuance():
    state = verify_csr(authorize(parse_request(request()), headers(), "strict"), csr_document())
    delivered = transport(state, response())
    assert delivered["state"] == "transport" and delivered["stages"] == list(STAGES[:4])
    assert delivered["cert_digest"] == CERT_BYTES.hex()
    with pytest.raises(ValueError):
        transport(state, response(content_type=MIME + "; charset=utf-8"))
    with pytest.raises(ValueError):
        transport(state, response(status=204))
    with pytest.raises(ValueError):
        transport(state, response(retry_after=30))
    issued = accept(delivered, certificate(), NOW + 10)
    assert issued["state"] == "response" and issued["stages"] == list(STAGES[:5])
    with pytest.raises(ValueError):
        accept(delivered, certificate(not_before=NOW - 120), NOW)
    with pytest.raises(ValueError):
        accept(delivered, certificate(not_after=END + 1), NOW)
    out = run_enrollment(request(), headers(), csr_document(), response(), certificate(), now=NOW)
    assert out["state"] == "issued" and out["stages"] == list(STAGES)
    assert out["subject"] == SUBJECT and out["mode"] == "tls-client"
    bad = run_enrollment(request(), headers(), csr_document(), response(body="short"), certificate(), now=NOW)
    assert bad["stage"] == "transport" and bad["stages"] == list(STAGES[:4])
