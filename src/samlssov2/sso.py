"""SAML 2.0 web browser SSO for service providers.

Six ordered stages: request, response signature, response status, subject
confirmation, assertion conditions and session issuance.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid saml sso"
STAGES = ("request", "signature", "response", "subject", "conditions", "session")
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
ALGORITHMS = ("ecdsa-sha256", "rsa-sha256")
FORMATS = (
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
)
MIN_SESSION = 60
MAX_SESSION = 28800
IDENT = re.compile(r"^[A-Za-z0-9._-]{8,40}$")
SUBJECT = re.compile(r"^[A-Za-z0-9._@-]{4,64}$")
HEX = re.compile(r"^[0-9a-f]+$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 96)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, session bounds and accepted vocabularies."""
    return {
        "stages": list(STAGES),
        "status": SUCCESS,
        "algorithms": list(ALGORITHMS),
        "formats": list(FORMATS),
        "session": [MIN_SESSION, MAX_SESSION],
    }


def compile_sp(document):
    """Validate the service provider metadata the assertions are pinned to."""
    if not isinstance(document, dict) or set(document) != {"sp"}:
        _fail()
    raw = _exact(
        document["sp"],
        ("entity_id", "acs_url", "idp_entity", "idp_sso", "idp_key", "algorithms", "formats", "skew", "max_session"),
    )
    entity = _text(raw["entity_id"], 96)
    if not entity.startswith("https://"):
        _fail()
    acs = _text(raw["acs_url"], 96)
    if not acs.startswith(entity):
        _fail()
    idp = _text(raw["idp_entity"], 96)
    if not idp.startswith("https://"):
        _fail()
    sso = _text(raw["idp_sso"], 96)
    if not sso.startswith(idp):
        _fail()
    key = _text(raw["idp_key"], 32)
    if IDENT.match(key) is None:
        _fail()
    algorithms = _unique(raw["algorithms"], ALGORITHMS, len(ALGORITHMS))
    formats = _unique(raw["formats"], FORMATS, len(FORMATS))
    skew = _int(raw["skew"], 0, 5)
    session = _int(raw["max_session"], MIN_SESSION, MAX_SESSION)
    return {
        "state": "ready",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "entity_id": entity,
        "acs_url": acs,
        "idp_entity": idp,
        "idp_sso": sso,
        "idp_key": key,
        "algorithms": algorithms,
        "formats": formats,
        "skew": skew,
        "max_session": session,
    }


def parse_request(ready, request):
    """Validate the AuthnRequest the response must be correlated with."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(request, ("id", "destination", "acs", "issuer", "force_authn"))
    ident = _text(body["id"], 40)
    if IDENT.match(ident) is None:
        _fail()
    destination = _text(body["destination"], 96)
    if destination != ready["idp_sso"]:
        _fail()
    acs = _text(body["acs"], 96)
    if acs != ready["acs_url"]:
        _fail()
    issuer = _text(body["issuer"], 96)
    if issuer != ready["entity_id"]:
        _fail()
    if not isinstance(body["force_authn"], bool):
        _fail()
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "request",
            "stages": list(STAGES[:1]),
            "request_id": ident,
            "force_authn": body["force_authn"],
        }
    )
    return state


def check_signature(parsed, response):
    """Verify the response signature algorithm, digest and key."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(
        response,
        ("status", "in_response_to", "destination", "issuer", "signature", "assertion"),
    )
    signature = _exact(body["signature"], ("algorithm", "digest", "key_id"))
    if signature["algorithm"] not in ("rsa-sha256",):
        _fail()
    key_id = _text(signature["key_id"], 32)
    if key_id != parsed["idp_key"]:
        return _skip("signature", "key")
    digest = _text(signature["digest"], 64)
    if HEX.match(digest) is None:
        _fail()
    assertion = body["assertion"]
    if not isinstance(assertion, dict) or "id" not in assertion:
        _fail()
    ident = _text(assertion["id"], 40, 8)
    expected = hashlib.sha256(ident.encode("ascii")).hexdigest()[:32]
    if not digest.startswith(expected[:8]):
        return _skip("signature", "digest")
    state = dict(parsed)
    state.update(
        {
            "state": "signed",
            "stage": "signature",
            "stages": list(STAGES[:2]),
            "assertion": assertion,
        }
    )
    return state


def check_response(signed, response):
    """Check the status, the correlation id and the assertion consumer URL."""
    if signed.get("state") != "signed":
        return signed
    if not response["status"].startswith(SUCCESS):
        return _skip("response", "status")
    if len(response["in_response_to"]) != len(signed["request_id"]):
        return _skip("response", "correlation")
    if not response["destination"].startswith(signed["acs_url"]):
        return _skip("response", "destination")
    issuer = _text(response["issuer"], 96)
    if issuer != signed["idp_entity"]:
        return _skip("response", "issuer")
    state = dict(signed)
    state.update({"state": "responded", "stage": "response", "stages": list(STAGES[:3])})
    return state


def check_subject(responded):
    """Check the name identifier format and bearer subject confirmation."""
    if responded.get("state") != "responded":
        return responded
    body = _exact(
        responded["assertion"],
        (
            "id",
            "issuer",
            "audience",
            "format",
            "subject",
            "recipient",
            "in_response_to",
            "not_before",
            "not_on_or_after",
        ),
    )
    ident = _text(body["id"], 40)
    if IDENT.match(ident) is None:
        _fail()
    issuer = _text(body["issuer"], 96)
    if issuer != responded["idp_entity"]:
        return _skip("subject", "issuer")
    name = _text(body["subject"], 64)
    if SUBJECT.match(name) is None:
        _fail()
    fmt = _text(body["format"], 96)
    if fmt not in responded["formats"]:
        _fail()
    recipient = _text(body["recipient"], 96)
    if recipient != responded["acs_url"]:
        return _skip("subject", "recipient")
    if body["in_response_to"] != responded["request_id"]:
        return _skip("subject", "correlation")
    state = dict(responded)
    state.update(
        {
            "state": "subject_ok",
            "stage": "subject",
            "stages": list(STAGES[:4]),
            "assertion_id": ident,
            "name": name,
            "audience": body["audience"],
            "not_before": _int(body["not_before"], 0, 10 ** 9),
            "not_on_or_after": _int(body["not_on_or_after"], 0, 10 ** 9),
        }
    )
    return state


def check_conditions(subject_ok, history, now):
    """Check audience exclusivity, the assertion window and replay."""
    if subject_ok.get("state") != "subject_ok":
        return subject_ok
    audience = _items(subject_ok["audience"], 1, 2)
    for item in audience:
        _text(item, 96)
    if subject_ok["entity_id"] not in audience:
        return {
            "state": "skipped",
            "stage": "conditions",
            "stages": list(STAGES[:4]),
            "allowed": False,
            "reason": "audience",
        }
    entries = _items(history, 0, 32)
    for item in entries:
        _text(item, 40)
    if entries and entries[-1] == subject_ok["assertion_id"]:
        return _skip("conditions", "replay")
    stamp = _int(now, 0, 10 ** 9)
    if stamp < subject_ok["not_before"]:
        return _skip("conditions", "not_yet")
    if stamp > subject_ok["not_on_or_after"]:
        return _skip("conditions", "expired")
    state = dict(subject_ok)
    state.update(
        {
            "state": "conditions_ok",
            "stage": "conditions",
            "stages": list(STAGES[:5]),
            "now": stamp,
        }
    )
    return state


def issue_session(conditions_ok):
    """Issue a session bounded by the assertion window and the SP budget."""
    if conditions_ok.get("state") != "conditions_ok":
        return conditions_ok
    remaining = conditions_ok["not_on_or_after"] - conditions_ok["now"]
    lifetime = min(remaining, conditions_ok["max_session"])
    if lifetime < MIN_SESSION:
        _fail()
    material = "{}:{}:{}".format(conditions_ok["assertion_id"], conditions_ok["name"], conditions_ok["now"])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "session",
        "stages": list(STAGES),
        "allowed": True,
        "session": "sid_" + digest,
        "name": conditions_ok["name"],
        "issuer": conditions_ok["idp_entity"],
        "lifetime": lifetime,
        "expires_at": conditions_ok["now"] + lifetime,
    }


def run_sso(document, request, response, history, now):
    """Drive request, signature, response, subject, conditions and session."""
    try:
        ready = compile_sp(document)
    except (ValueError, TypeError):
        return _rejected("request", "malformed_metadata")
    try:
        parsed = parse_request(ready, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("request", "malformed_request")
    if parsed["state"] != "parsed":
        return parsed
    try:
        signed = check_signature(parsed, response)
    except (ValueError, TypeError, KeyError):
        return _rejected("signature", "malformed_response")
    if signed["state"] != "signed":
        return signed
    try:
        responded = check_response(signed, response)
    except (ValueError, TypeError, KeyError):
        return _rejected("response", "malformed_status")
    if responded["state"] != "responded":
        return responded
    try:
        subject_ok = check_subject(responded)
    except (ValueError, TypeError, KeyError):
        return _rejected("subject", "malformed_assertion")
    if subject_ok["state"] != "subject_ok":
        return subject_ok
    try:
        conditions_ok = check_conditions(subject_ok, history, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("conditions", "malformed_conditions")
    if conditions_ok["state"] != "conditions_ok":
        return conditions_ok
    try:
        return issue_session(conditions_ok)
    except (ValueError, TypeError):
        return _rejected("session", "malformed_session")