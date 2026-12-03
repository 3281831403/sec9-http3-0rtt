"""Public contract tests for the http3 early data gate."""

from __future__ import annotations

import pytest

from h3rtt import (
    accept_early,
    advance_early,
    check_method,
    check_ticket,
    open_early,
    parse_params,
    parse_ticket,
    replay_accept,
    run_early,
)

NONCE = "ab" * 16
NOW = 1300
PARAMS = {
    "max_early_data_size": 16384,
    "max_udp_payload": 1350,
    "origins": ["https://api.example.com", "https://cdn.example.com"],
    "retry_required": True,
}
TICKET = {
    "nonce": NONCE,
    "issued_at": 1000,
    "lifetime": 600,
    "ticket_age_add": 7,
    "max_early_data": 4096,
    "alpn": "h3",
    "server_name": "api.example.com",
    "origin": "https://api.example.com",
}
REQUEST = {
    "method": "GET",
    "path": "/v1/items",
    "body_bytes": 0,
    "early_data_bytes": 2048,
    "alpn": "h3",
    "server_name": "api.example.com",
    "origin": "https://api.example.com",
}


def test_parameters_and_tickets() -> None:
    assert parse_params(PARAMS)["max_early_data_size"] == 16384
    assert parse_ticket(TICKET)["nonce"] == NONCE
    with pytest.raises(ValueError):
        parse_params(dict(PARAMS, max_early_data_size=65537))
    with pytest.raises(ValueError):
        parse_params(dict(PARAMS, max_udp_payload=1199))
    with pytest.raises(ValueError):
        parse_params(dict(PARAMS, origins=[]))
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, nonce="ab" * 17))
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, lifetime=0))
    with pytest.raises(ValueError):
        parse_ticket(dict(TICKET, alpn="h3-29", joker=1))


def test_method_and_ticket_window() -> None:
    assert check_method("GET") is True
    assert check_method("HEAD") is True
    assert check_method("OPTIONS") is True
    assert check_method("TRACE") is False
    assert check_method("POST") is False
    assert check_method("DELETE") is False
    assert check_ticket(TICKET, 1000) == {"valid": True, "reason": "fresh"}
    assert check_ticket(TICKET, 1600) == {"valid": True, "reason": "fresh"}
    assert check_ticket(TICKET, 1601)["reason"] == "ticket expired"
    assert check_ticket(TICKET, 999)["reason"] == "ticket issued in the future"


def test_replay_cache() -> None:
    cache = {}
    first = replay_accept(cache, NONCE, 1000, 60)
    assert first == {"replayed": False, "cache": {NONCE: 1000}}
    assert cache == {}
    assert first["cache"] == {NONCE: 1000}
    assert replay_accept(first["cache"], NONCE, 1030, 60)["replayed"] is True
    assert replay_accept(first["cache"], NONCE, 1060, 60)["replayed"] is False
    assert replay_accept(first["cache"], "cd" * 16, 1030, 60)["replayed"] is False
    assert first["cache"] == {NONCE: 1000}


def test_early_acceptance() -> None:
    assert accept_early(PARAMS, TICKET, REQUEST, NOW, {}, 60)["accepted"] is True
    disabled = dict(PARAMS, max_early_data_size=0)
    assert accept_early(disabled, TICKET, REQUEST, NOW, {}, 60)["reason"] == "early data disabled"
    traced = dict(REQUEST, method="TRACE")
    assert accept_early(PARAMS, TICKET, traced, NOW, {}, 60)["reason"] == "unsafe method"
    big = dict(REQUEST, early_data_bytes=20000)
    assert accept_early(PARAMS, TICKET, big, NOW, {}, 60)["reason"] == "too much early data"
    tight = dict(TICKET, max_early_data=1024)
    assert accept_early(PARAMS, tight, REQUEST, NOW, {}, 60)["reason"] == "too much early data"
    evil = dict(REQUEST, origin="https://evil.example.com")
    assert accept_early(PARAMS, TICKET, evil, NOW, {}, 60)["reason"] == "origin not allowed"
    assert accept_early(PARAMS, TICKET, dict(REQUEST, alpn="h2"), NOW, {}, 60)["reason"] == "alpn mismatch"
    assert accept_early(PARAMS, TICKET, REQUEST, 1700, {}, 60)["reason"] == "ticket expired"
    seen = {NONCE: NOW - 10}
    assert accept_early(PARAMS, TICKET, REQUEST, NOW, seen, 60)["reason"] == "replay"


def test_early_pipeline() -> None:
    spec = {"params": PARAMS, "ticket": TICKET, "request": REQUEST, "now": NOW, "cache": {}, "window": 60}
    session = open_early(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_early(session, "ticket")
    params = advance_early(session, "params")
    assert params["stage"] == "params"
    assert session["params"] is None
    with pytest.raises(ValueError):
        advance_early(params, "params")
    with pytest.raises(ValueError):
        advance_early(params, "replay")
    ticket = advance_early(params, "ticket")
    assert ticket["screen"] is None
    replay = advance_early(ticket, "replay")
    assert replay["replay"] == {"replayed": False, "cache": {NONCE: NOW}}
    accepted = advance_early(replay, "accept")
    expected = {"accepted": True, "reason": "accepted", "cache": {NONCE: NOW}}
    assert accepted["result"] == expected
    assert run_early(spec) == expected
    skipped = dict(spec, request=dict(REQUEST, method="POST"))
    assert run_early(skipped)["reason"] == "unsafe method"
    assert run_early(skipped)["cache"] == {}