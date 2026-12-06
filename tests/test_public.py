"""Public acceptance tests for SAML 2.0 web browser SSO."""

from __future__ import annotations

import hashlib

import pytest

from samlssov2 import (
    STAGES,
    check_conditions,
    check_response,
    check_signature,
    check_subject,
    compile_sp,
    issue_session,
    parse_request,
    profile,
    run_sso,
)

ENTITY = "https://sp.example"
ACS = ENTITY + "/acs"
IDP = "https://idp.example"
SSO_URL = IDP + "/sso"
KEY = "idp-signing-key-01"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
AID = "assertion-0001"
RID = "id-0001-request"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"


def document(**over):
    raw = {
        "entity_id": ENTITY,
        "acs_url": ACS,
        "idp_entity": IDP,
        "idp_sso": SSO_URL,
        "idp_key": KEY,
        "algorithms": ["rsa-sha256"],
        "formats": [PERSISTENT, TRANSIENT],
        "skew": 2,
        "max_session": 1200,
    }
    raw.update(over)
    return {"sp": raw}


def request(**over):
    raw = {"id": RID, "destination": SSO_URL, "acs": ACS, "issuer": ENTITY, "force_authn": False}
    raw.update(over)
    return raw


def assertion(**over):
    raw = {
        "id": AID,
        "issuer": IDP,
        "audience": [ENTITY],
        "format": PERSISTENT,
        "subject": "user-42",
        "recipient": ACS,
        "in_response_to": RID,
        "not_before": 900,
        "not_on_or_after": 2000,
    }
    raw.update(over)
    return raw


def response(**over):
    body = assertion(**over.pop("assertion", {}))
    raw = {
        "status": SUCCESS,
        "in_response_to": RID,
        "destination": ACS,
        "issuer": IDP,
        "signature": {
            "algorithm": "rsa-sha256",
            "digest": hashlib.sha256(body["id"].encode("ascii")).hexdigest()[:32],
            "key_id": KEY,
        },
        "assertion": body,
    }
    raw.update(over)
    return raw


def ready(**over):
    return compile_sp(document(**over))


def parsed(**over):
    return parse_request(ready(), request(**over))


def signed(resp=None, state=None):
    return check_signature(state or parsed(), resp or response())


def responded(resp=None):
    body = resp or response()
    return check_response(check_signature(parsed(), body), body)


def subject_ok(resp=None):
    body = resp or response()
    return check_subject(check_response(check_signature(parsed(), body), body))


def conditions_ok(resp=None, history=None, now=1000):
    body = resp or response()
    return check_conditions(check_subject(check_response(check_signature(parsed(), body), body)), history or [], now)


def test_status_and_correlation_are_exact():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["status"] == SUCCESS
    assert front["algorithms"] == ["ecdsa-sha256", "rsa-sha256"]
    assert parsed()["state"] == "parsed"

    marked = responded(response(status=SUCCESS + "-marker"))
    assert marked["state"] == "skipped" and marked["reason"] == "status"

    shifted = responded(response(in_response_to="id-0002-request"))
    assert shifted["state"] == "skipped" and shifted["reason"] == "correlation"
    assert responded()["state"] == "responded"


def test_destination_and_signature_algorithm():
    deflected = responded(response(destination=ACS + "/extra"))
    assert deflected["state"] == "skipped" and deflected["reason"] == "destination"

    with pytest.raises(ValueError):
        check_signature(parsed(), response(signature={"algorithm": "md5", "digest": "0" * 32, "key_id": KEY}))

    ecdsa = compile_sp(document(algorithms=["ecdsa-sha256"]))
    state = check_signature(
        parse_request(ecdsa, request()),
        response(signature={"algorithm": "ecdsa-sha256", "digest": hashlib.sha256(AID.encode()).hexdigest()[:32], "key_id": KEY}),
    )
    assert state["state"] == "signed"


def test_signature_digest_and_audience_exclusivity():
    body = response()
    body["signature"]["digest"] = body["signature"]["digest"][:-2] + "00"
    wrong = signed(body)
    assert wrong["state"] == "skipped" and wrong["reason"] == "digest"

    shared = conditions_ok(response(assertion={"audience": [ENTITY, "https://other.example"]}))
    assert shared["state"] == "skipped" and shared["reason"] == "audience"
    assert conditions_ok()["state"] == "conditions_ok"


def test_assertion_window_edges():
    early = conditions_ok(now=897)
    assert early["state"] == "skipped" and early["reason"] == "not_yet"
    assert conditions_ok(now=898)["state"] == "conditions_ok"

    late = conditions_ok(now=2000)
    assert late["state"] == "skipped" and late["reason"] == "expired"
    assert conditions_ok(now=1999)["state"] == "conditions_ok"


def test_replay_and_session_bounds():
    replay = conditions_ok(history=[AID, "assertion-0002"])
    assert replay["state"] == "skipped" and replay["reason"] == "replay"

    done = run_sso(document(), request(), response(), [], 1000)
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert done["lifetime"] == 1000 and done["expires_at"] == 2000
    assert done["session"].startswith("sid_") and len(done["session"]) == 28
    assert done == run_sso(document(), request(), response(), [], 1000)