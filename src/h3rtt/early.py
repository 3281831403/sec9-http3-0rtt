"""HTTP/3 early data: transport parameters, tickets, the replay window and the
five stage early acceptance.

An acceptance walks ``received -> params -> ticket -> replay -> accept``.
"""

from __future__ import annotations

import copy

STAGES = ("received", "params", "ticket", "replay", "accept")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
PARAM_KEYS = {"max_early_data_size", "max_udp_payload", "origins", "retry_required"}
TICKET_KEYS = {"nonce", "issued_at", "lifetime", "ticket_age_add", "max_early_data", "alpn", "server_name", "origin"}
REQUEST_KEYS = {"method", "path", "body_bytes", "early_data_bytes", "alpn", "server_name", "origin"}
SPEC_KEYS = {"params", "ticket", "request", "now", "cache", "window"}

_HEX = set("0123456789abcdef")
_LABEL = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_ALPN = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _hostname(text, what):
    """Validate one lowercase dns name."""
    if not isinstance(text, str) or not 1 <= len(text) <= 253:
        raise ValueError("%s holds one to two hundred and fifty three characters" % what)
    labels = text.split(".")
    if len(labels) < 2:
        raise ValueError("%s carries at least two labels" % what)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError("%s labels hold one to sixty three characters" % what)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError("%s labels cannot start or end with a dash" % what)
        if any(char not in _LABEL for char in label):
            raise ValueError("%s allows lowercase letters, digits and dashes" % what)
    return text


def _origin(text):
    """Validate one serialized origin."""
    if not isinstance(text, str) or not text.startswith("https://"):
        raise ValueError("origins start with https")
    return "https://" + _hostname(text[len("https://"):], "an origin")


def parse_params(doc):
    """Validate one set of transport parameters."""
    if not isinstance(doc, dict) or set(doc) != PARAM_KEYS:
        raise ValueError("parameters carry the four expected fields")
    size = doc["max_early_data_size"]
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= 65536:
        raise ValueError("max_early_data_size runs from zero to sixty five thousand five hundred and thirty six")
    payload = doc["max_udp_payload"]
    if not isinstance(payload, int) or isinstance(payload, bool) or not 1200 <= payload <= 65527:
        raise ValueError("max_udp_payload runs from twelve hundred to sixty five thousand five hundred and twenty seven")
    origins = doc["origins"]
    if not isinstance(origins, (list, tuple)) or not 1 <= len(origins) <= 8:
        raise ValueError("origins holds one to eight entries")
    checked = []
    for entry in origins:
        origin = _origin(entry)
        if origin in checked:
            raise ValueError("origins are unique")
        checked.append(origin)
    if not isinstance(doc["retry_required"], bool):
        raise ValueError("retry_required is a boolean")
    return {
        "max_early_data_size": size,
        "max_udp_payload": payload,
        "origins": checked,
        "retry_required": doc["retry_required"],
    }


def parse_ticket(doc):
    """Validate one resumption ticket."""
    if not isinstance(doc, dict) or set(doc) != TICKET_KEYS:
        raise ValueError("a ticket carries the eight expected fields")
    nonce = doc["nonce"]
    if not isinstance(nonce, str) or len(nonce) != 32:
        raise ValueError("ticket nonces are sixteen bytes of hex")
    if any(char not in _HEX for char in nonce):
        raise ValueError("ticket nonces are lowercase hex")
    for key in ("issued_at", "ticket_age_add"):
        value = doc[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("%s is a non negative integer" % key)
    lifetime = doc["lifetime"]
    if not isinstance(lifetime, int) or isinstance(lifetime, bool) or not 1 <= lifetime <= 604800:
        raise ValueError("ticket lifetimes run from one second to seven days")
    cap = doc["max_early_data"]
    if not isinstance(cap, int) or isinstance(cap, bool) or not 0 <= cap <= 65536:
        raise ValueError("max_early_data runs from zero to sixty five thousand five hundred and thirty six")
    alpn = doc["alpn"]
    if not isinstance(alpn, str) or not 1 <= len(alpn) <= 16:
        raise ValueError("alpn identifiers hold one to sixteen characters")
    if any(char not in _ALPN for char in alpn):
        raise ValueError("alpn identifiers allow lowercase letters, digits and dashes")
    return {
        "nonce": nonce,
        "issued_at": doc["issued_at"],
        "lifetime": lifetime,
        "ticket_age_add": doc["ticket_age_add"],
        "max_early_data": cap,
        "alpn": alpn,
        "server_name": _hostname(doc["server_name"], "the ticket server name"),
        "origin": _origin(doc["origin"]),
    }


def _parse_request(doc):
    """Validate one early request."""
    if not isinstance(doc, dict) or set(doc) != REQUEST_KEYS:
        raise ValueError("a request carries the seven expected fields")
    method = doc["method"]
    if not isinstance(method, str) or not 1 <= len(method) <= 16:
        raise ValueError("methods are short uppercase tokens")
    if any(char not in set("ABCDEFGHIJKLMNOPQRSTUVWXYZ") for char in method):
        raise ValueError("methods are uppercase tokens")
    path = doc["path"]
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 1024:
        raise ValueError("paths start with a slash")
    for key in ("body_bytes", "early_data_bytes"):
        value = doc[key]
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 65536:
            raise ValueError("%s runs from zero to sixty five thousand five hundred and thirty six" % key)
    alpn = doc["alpn"]
    if not isinstance(alpn, str) or not 1 <= len(alpn) <= 16 or any(char not in _ALPN for char in alpn):
        raise ValueError("alpn identifiers allow lowercase letters, digits and dashes")
    return {
        "method": method,
        "path": path,
        "body_bytes": doc["body_bytes"],
        "early_data_bytes": doc["early_data_bytes"],
        "alpn": alpn,
        "server_name": _hostname(doc["server_name"], "the request server name"),
        "origin": _origin(doc["origin"]),
    }


def check_method(method):
    """Report whether a method may travel as early data."""
    if not isinstance(method, str):
        raise ValueError("methods are strings")
    return method in SAFE_METHODS


def check_ticket(ticket, now):
    """Report whether a ticket is still usable at this clock reading."""
    if not isinstance(ticket, dict) or set(ticket) != TICKET_KEYS:
        raise ValueError("a ticket carries the eight expected fields")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("now is an integer clock reading")
    if ticket["issued_at"] > now:
        return {"valid": False, "reason": "ticket issued in the future"}
    if now - ticket["issued_at"] > ticket["lifetime"]:
        return {"valid": False, "reason": "ticket expired"}
    return {"valid": True, "reason": "fresh"}


def replay_accept(cache, nonce, now, window):
    """Record a ticket in a new cache and report whether it is a replay."""
    if not isinstance(cache, dict):
        raise ValueError("the replay cache is a mapping")
    if not isinstance(nonce, str) or len(nonce) != 32:
        raise ValueError("replay keys are sixteen bytes of hex")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("now is an integer clock reading")
    if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 86400:
        raise ValueError("the replay window runs from one second to one day")
    last = cache.get(nonce)
    if last is not None and now - last < window:
        return {"replayed": True, "cache": dict(cache)}
    updated = dict(cache)
    updated[nonce] = now
    return {"replayed": False, "cache": updated}


def _screen(params, ticket, request, now):
    """Return the first screening reason or None when every check passes."""
    if params["max_early_data_size"] == 0:
        return "early data disabled"
    if not check_method(request["method"]):
        return "unsafe method"
    if request["alpn"] != ticket["alpn"]:
        return "alpn mismatch"
    if request["server_name"] != ticket["server_name"]:
        return "server name mismatch"
    if request["origin"] not in params["origins"]:
        return "origin not allowed"
    if request["origin"] != ticket["origin"]:
        return "origin mismatch"
    cap = min(params["max_early_data_size"], ticket["max_early_data"])
    if request["early_data_bytes"] > cap:
        return "too much early data"
    freshness = check_ticket(ticket, now)
    if not freshness["valid"]:
        return freshness["reason"]
    return None


def accept_early(params, ticket, request, now, cache, window):
    """Decide one early request and return the refreshed replay cache."""
    checked_params = parse_params(params)
    checked_ticket = parse_ticket(ticket)
    checked_request = _parse_request(request)
    if not isinstance(cache, dict):
        raise ValueError("the replay cache is a mapping")
    reason = _screen(checked_params, checked_ticket, checked_request, now)
    if reason is not None:
        return {"accepted": False, "reason": reason, "cache": dict(cache)}
    verdict = replay_accept(cache, checked_ticket["nonce"], now, window)
    if verdict["replayed"]:
        return {"accepted": False, "reason": "replay", "cache": verdict["cache"]}
    return {"accepted": True, "reason": "accepted", "cache": verdict["cache"]}


def open_early(spec):
    """Open an early acceptance in the received stage, copying the spec."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("a spec holds params, ticket, request, now, cache and window")
    return {
        "stage": "received",
        "spec": copy.deepcopy(spec),
        "params": None,
        "ticket": None,
        "request": None,
        "screen": None,
        "replay": None,
        "result": None,
    }


def advance_early(session, stage):
    """Move an acceptance exactly one stage forward and return the new state."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live acceptance")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("early stages advance one step at a time")
    state = copy.deepcopy(session)
    if stage == "params":
        state["params"] = parse_params(state["spec"]["params"])
        state["ticket"] = parse_ticket(state["spec"]["ticket"])
        state["request"] = _parse_request(state["spec"]["request"])
    elif stage == "ticket":
        state["screen"] = _screen(state["params"], state["ticket"], state["request"], state["spec"]["now"])
    elif stage == "replay":
        if state["screen"] is None:
            state["replay"] = replay_accept(
                state["spec"]["cache"], state["ticket"]["nonce"], state["spec"]["now"], state["spec"]["window"]
            )
    else:
        if state["screen"] is not None:
            state["result"] = {"accepted": False, "reason": state["screen"], "cache": dict(state["spec"]["cache"])}
        elif state["replay"]["replayed"]:
            state["result"] = {"accepted": False, "reason": "replay", "cache": state["replay"]["cache"]}
        else:
            state["result"] = {"accepted": True, "reason": "accepted", "cache": state["replay"]["cache"]}
    state["stage"] = stage
    return state


def run_early(spec):
    """Run the whole early pipeline and return its result."""
    session = open_early(spec)
    for stage in STAGES[1:]:
        session = advance_early(session, stage)
    return dict(session["result"])