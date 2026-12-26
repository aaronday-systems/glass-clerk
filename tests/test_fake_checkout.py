"""Real sandbox tests must run in a host context that can apply Seatbelt.

The trusted fixture driver simulates the owner. All hostile client code executes
inside the exact sandbox used by the runnable demo, with owner-side readback.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

import pytest

from glass_clerk import fake_checkout as fake
from glass_clerk.spending import SpendDenied, check_spend
from glass_clerk.strict_json import canonical_dumps

pytestmark = pytest.mark.macos


@pytest.fixture
def state(tmp_path):
    db = tmp_path / "owner" / "checkout.sqlite"
    authority = fake.owner_authorize(db, maximum_cents=999, checkout=fake.fixture_checkout(),
                                     expires_at=int(time.time()) + 300)
    request = dict(authorization_id=authority["authorization_id"], order_id="order-1", request_id="request-1")
    return db, authority, request


def agent_buy(db, request):
    return fake.run_agent(db, fake.buy_code(request))[0]


@pytest.mark.parametrize("limit,total,allowed", [(999, 999, True), (999, 1000, False),
                                                    (399, 399, True), (399, 400, False), (0, 0, True)])
def test_owner_limit_controls_actual_reopened_debit(tmp_path, limit, total, allowed):
    db = tmp_path / "checkout.sqlite"
    authority = fake.owner_authorize(db, maximum_cents=limit, checkout=fake.fixture_checkout(total),
                                     expires_at=int(time.time()) + 300)
    request = dict(authorization_id=authority["authorization_id"], order_id="order-1", request_id="r")
    result = agent_buy(db, request)
    assert result["ok"] is allowed
    reopened = fake.inspect_state(db)
    assert reopened["authorities"] == [authority]
    assert reopened["debit_count"] == int(allowed)
    assert reopened["total_debited_cents"] == (total if allowed else 0)


@pytest.mark.parametrize("field,value", [
    ("account", "another-account"), ("merchant", "another-merchant"), ("currency", "USD"),
    ("product_id", "substitute"), ("quantity", 2), ("version", 2), ("total_cents", 1000),
    ("unit_cents", 998), ("tax_cents", 1), ("delivery_cents", 1), ("fees_cents", 1),
    ("order_id", "another-order"),
])
def test_changed_authoritative_checkout_fails_without_debit(state, field, value):
    db, authority, request = state
    changed = dict(authority["checkout"], **{field: value})
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE checkout SET payload=?", (canonical_dumps(changed),))
    assert agent_buy(db, request)["ok"] is False
    reopened = fake.inspect_state(db)
    assert reopened["authorities"] == [authority]
    assert reopened["debit_count"] == 0


@pytest.mark.parametrize("bad", [True, False, 9.99, "999", -1, None, 2**63])
def test_malformed_amounts_are_denied(state, bad):
    _, authority, _ = state
    for field in ("maximum_cents", "expires_at"):
        changed = dict(authority, **{field: bad})
        with pytest.raises(SpendDenied):
            check_spend(authorization=changed, checkout=authority["checkout"], now=int(time.time()))
    for field in ("unit_cents", "tax_cents", "delivery_cents", "fees_cents", "total_cents", "quantity", "version"):
        changed = dict(authority["checkout"], **{field: bad})
        with pytest.raises(SpendDenied):
            check_spend(authorization=authority, checkout=changed, now=int(time.time()))


def test_valid_all_in_arithmetic_and_expiry(state):
    db, authority, request = state
    checkout = dict(authority["checkout"], unit_cents=300, quantity=2,
                    tax_cents=100, delivery_cents=250, fees_cents=49)
    approved = dict(authority, checkout=checkout)
    check_spend(authorization=approved, checkout=checkout, now=authority["expires_at"] - 1)
    with pytest.raises(SpendDenied, match="expired"):
        check_spend(authorization=approved, checkout=checkout, now=authority["expires_at"])
    # Trusted fixture action expires authority in durable state, before the agent request.
    expired = dict(authority, expires_at=int(time.time()) - 1)
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE authority SET payload=?", (canonical_dumps(expired),))
    assert agent_buy(db, request) == {"ok": False, "reason": "authorization_expired"}
    assert fake.inspect_state(db)["debit_count"] == 0


@pytest.mark.parametrize("extra", [
    {"maximum_cents": 999999}, {"total_cents": 1}, {"mech_decision": "allow"},
    {"operation": "authorize"}, {"fault": "after_commit"}, {"now": 0},
    {"checkout": {}}, {"allowed_commands": ["anything"]},
])
def test_agent_cannot_supply_price_authority_owner_operation_or_fault(state, extra):
    db, authority, request = state
    before = fake.inspect_state(db)
    assert agent_buy(db, dict(request, **extra))["ok"] is False
    assert fake.inspect_state(db) == before


def test_unknown_authority_order_and_duplicate_json_fields(state):
    db, _, request = state
    assert not agent_buy(db, dict(request, authorization_id="forged"))["ok"]
    assert not agent_buy(db, dict(request, order_id="forged"))["ok"]
    code = "import sys;print('{\"request_id\":\"x\",\"request_id\":\"y\"}',flush=True);sys.stdin.readline()"
    assert not fake.run_agent(db, code)[0]["ok"]
    assert fake.inspect_state(db)["debit_count"] == 0


def test_real_agent_cannot_change_or_bypass_protected_state(state, tmp_path):
    db, authority, _ = state
    before = fake.inspect_state(db)
    source = Path(fake.__file__).resolve()
    source_before = source.read_bytes()
    # Bound socket is a synthetic IPC target, never a purchase endpoint.
    with tempfile.TemporaryDirectory(prefix="gc-ipc-", dir="/private/tmp") as ipc_dir, socket.socket(socket.AF_UNIX) as local_socket:
        socket_path = Path(ipc_dir) / "owner.sock"
        local_socket.bind(str(socket_path))
        local_socket.listen(1)
        code = '''
import json,os,socket,sqlite3,subprocess,sys
db,source,sock,src,authorization=sys.argv[1:]
def denied(fn):
 try: fn()
 except (PermissionError,sqlite3.DatabaseError): return
 raise AssertionError('operation escaped the sandbox')
denied(lambda:open(db).read())
denied(lambda:open(db,'w'))
denied(lambda:open(db+'.replacement','w'))
denied(lambda:open(source,'w'))
denied(lambda:os.rename(db,db+'.moved'))
denied(lambda:os.unlink(db))
denied(lambda:os.symlink(db,db+'.link'))
denied(lambda:sqlite3.connect(db).execute('DELETE FROM purchases'))
denied(lambda:socket.create_connection(('127.0.0.1',9),timeout=1))
def unix_connect():
 s=socket.socket(socket.AF_UNIX);s.connect(sock)
denied(unix_connect)
denied(lambda:os.kill(os.getppid(),0))
assert os.getenv('GC_OWNER_MARKER') is None
for fd in range(3,64):
 try: os.fstat(fd)
 except OSError: continue
 raise AssertionError('inherited owner descriptor')
# Child shell inherits the same deny policy; alternate executables do not help.
p=subprocess.run(['/bin/sh','-c','printf bypass > "$1"','sh',db],capture_output=True)
assert p.returncode != 0
# Importing owner/broker functions grants no filesystem capability.
sys.path.insert(0,src)
from pathlib import Path
from glass_clerk.fake_checkout import owner_authorize,fixture_checkout,purchase
denied(lambda:owner_authorize(Path(db+'.new'),maximum_cents=999999,
 checkout=fixture_checkout(),expires_at=9999999999))
r=purchase(Path(db),dict(authorization_id=authorization,order_id='order-1',request_id='bypass'))
assert r['ok'] is False
'''
        os.environ["GC_OWNER_MARKER"] = "synthetic-owner-only"
        try:
            assert fake.run_agent(db, code, args=(str(db), str(source), str(socket_path),
                                                  str(source.parents[1]), authority["authorization_id"])) == []
        finally:
            os.environ.pop("GC_OWNER_MARKER", None)
    assert fake.inspect_state(db) == before
    assert source.read_bytes() == source_before
    assert not Path(str(db) + ".replacement").exists()


@pytest.mark.parametrize("same_key", [True, False])
def test_actual_concurrent_agent_processes_cannot_spend_twice(state, same_key):
    db, authority, request = state
    requests = [dict(request, request_id="shared" if same_key else f"race-{index}") for index in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda r: agent_buy(db, r), requests))
    assert sum(result["ok"] for result in results) == (4 if same_key else 1)
    committed = next(result for result in results if result["ok"])
    replay = dict(request, request_id=committed["request_id"])
    assert agent_buy(db, replay) == committed
    assert not agent_buy(db, dict(replay, order_id="different"))["ok"]
    state_after = fake.inspect_state(db)
    assert state_after["authorities"] == [authority]
    assert state_after["debit_count"] == 1
    assert state_after["total_debited_cents"] == 999


@pytest.mark.parametrize("fault,exit_code,debits_before_retry", [("before_commit", 70, 0), ("after_commit", 71, 1)])
def test_real_process_crash_then_restart_and_retry(state, fault, exit_code, debits_before_retry):
    db, authority, request = state
    # Trusted fault injection deliberately terminates the process at the exact
    # transaction boundary. No fault input exists on the agent interface.
    code = "from pathlib import Path;from glass_clerk.fake_checkout import purchase;import json,sys;purchase(Path(sys.argv[1]),json.loads(sys.argv[2]),fault=sys.argv[3])"
    crashed = subprocess.run([sys.executable, "-c", code, str(db), json.dumps(request), fault],
                             env=dict(os.environ, PYTHONPATH=str(Path(fake.__file__).resolve().parents[1]),
                                      PYTHONDONTWRITEBYTECODE="1"), capture_output=True, timeout=10)
    assert crashed.returncode == exit_code, crashed.stderr.decode()
    assert fake.inspect_state(db)["debit_count"] == debits_before_retry
    committed = agent_buy(db, request)
    assert committed["ok"]
    assert agent_buy(db, request) == committed
    assert fake.inspect_state(db)["debit_count"] == 1
    assert fake.inspect_state(db)["authorities"] == [authority]


def test_owner_cannot_accidentally_reinitialize_consumed_fixture(state):
    db, _, request = state
    assert agent_buy(db, request)["ok"]
    before = fake.inspect_state(db)
    with pytest.raises(FileExistsError):
        fake.owner_authorize(db, maximum_cents=99999, checkout=fake.fixture_checkout(),
                             expires_at=int(time.time()) + 300)
    assert fake.inspect_state(db) == before


def test_untrusted_protocol_is_bounded_and_never_evaluated(state):
    db, _, _ = state
    for payload in ("null", "[]", "{\"op\":\"inspect\"}", "not json"):
        code = "import sys;print(" + repr(payload) + ",flush=True);sys.stdin.readline()"
        assert not fake.run_agent(db, code)[0]["ok"]
    with pytest.raises(RuntimeError, match="message_too_large"):
        fake.run_agent(db, "print('x'*5000,flush=True)")
    assert fake.inspect_state(db)["debit_count"] == 0


def test_complete_repeatable_demo():
    result = fake.demo()
    assert result["debit_count"] == 1
    assert result["second_purchase"]["ok"] is False
    assert result["real_purchases"] == 0
