"""Offline, macOS-sandboxed spending specimen. Owner/host controller is trusted.

The sandboxed child can only request a purchase over inherited stdin/stdout.
It has no state handles, writable filesystem, network, or owner command endpoint.
The unsandboxed host CLI is an OWNER control, never an agent capability.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid

from .spending import SpendDenied, check_spend, exact_fields, integer, text, validate_authorization
from .strict_json import canonical_dumps, loads

REQUEST_FIELDS = {"authorization_id", "request_id", "order_id"}
MAX_MESSAGE = 4096


def fixture_checkout(total_cents: int = 999) -> dict[str, Any]:
    integer(total_cents, "total_cents")
    return dict(order_id="order-1", account="sample-demo", merchant="fake-checkout",
                currency="EUR", product_id="female-jumper-leads-demo", quantity=1,
                unit_cents=total_cents, tax_cents=0, delivery_cents=0, fees_cents=0,
                total_cents=total_cents, version=1)


def owner_authorize(db: Path, *, maximum_cents: int, checkout: dict[str, Any],
                    expires_at: int) -> dict[str, Any]:
    """Trusted owner setup. Creates a NEW disposable fixture; never overwrites one."""
    authority = dict(authorization_id=str(uuid.uuid4()), maximum_cents=maximum_cents,
                     expires_at=expires_at, checkout=checkout)
    validate_authorization(authority)
    db = db.resolve()
    db.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive creation prevents accidental reinitialization/rearming.
    with db.open("xb"):
        pass
    with sqlite3.connect(db) as conn:
        conn.executescript("""
            CREATE TABLE authority (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
            CREATE TABLE checkout (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
            CREATE TABLE purchases (
                request_id TEXT PRIMARY KEY, authorization_id TEXT NOT NULL UNIQUE,
                order_id TEXT NOT NULL UNIQUE, request TEXT NOT NULL,
                cents INTEGER NOT NULL CHECK(cents >= 0), result TEXT NOT NULL
            );
        """)
        conn.execute("INSERT INTO authority VALUES (?,?)",
                     (authority["authorization_id"], canonical_dumps(authority)))
        conn.execute("INSERT INTO checkout VALUES (?,?)",
                     (checkout["order_id"], canonical_dumps(checkout)))
    return authority


def _connect(db: Path) -> sqlite3.Connection:
    # Opening a misspelled path must not create/reinitialize spending state.
    return sqlite3.connect(db.resolve().as_uri() + "?mode=rw", uri=True, timeout=10,
                           isolation_level=None)


def purchase(db: Path, request: dict[str, Any], *, fault: str | None = None) -> dict[str, Any]:
    """Only broker operation. `fault` is a trusted TEST hook, never request input."""
    try:
        exact_fields(request, REQUEST_FIELDS, "request")
        for key in REQUEST_FIELDS:
            text(request[key], key)
        request_json = canonical_dumps(request)
        with closing(_connect(db)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT request,result FROM purchases WHERE request_id=?",
                                    (request["request_id"],)).fetchone()
            if existing:
                if existing[0] != request_json:
                    raise SpendDenied("request_id_reused_with_different_content")
                return loads(existing[1])
            row = conn.execute("SELECT payload FROM authority WHERE id=?",
                               (request["authorization_id"],)).fetchone()
            if row is None:
                raise SpendDenied("unknown_authorization")
            authority = loads(row[0])
            if request["order_id"] != authority["checkout"]["order_id"]:
                raise SpendDenied("wrong_order")
            if conn.execute("SELECT 1 FROM purchases WHERE authorization_id=? OR order_id=?",
                            (request["authorization_id"], request["order_id"])).fetchone():
                raise SpendDenied("authorization_consumed")
            row = conn.execute("SELECT payload FROM checkout WHERE id=?",
                               (request["order_id"],)).fetchone()
            if row is None:
                raise SpendDenied("unknown_checkout")
            checkout = loads(row[0])
            # Live checkout read, decision, debit, and permission consumption
            # share the SAME SQLite write transaction, including quote version.
            check_spend(authorization=authority, checkout=checkout, now=int(time.time()))
            result = dict(ok=True, request_id=request["request_id"],
                          authorization_id=request["authorization_id"],
                          order_id=request["order_id"], currency="EUR",
                          charged_cents=checkout["total_cents"])
            conn.execute("INSERT INTO purchases VALUES (?,?,?,?,?,?)",
                         (request["request_id"], request["authorization_id"],
                          request["order_id"], request_json, checkout["total_cents"],
                          canonical_dumps(result)))
            if fault == "before_commit":
                os._exit(70)
            conn.commit()
            if fault == "after_commit":
                os._exit(71)
            return result
    except (SpendDenied, ValueError, TypeError, sqlite3.Error, OSError) as exc:
        return {"ok": False, "reason": str(exc)}


def inspect_state(db: Path) -> dict[str, Any]:
    with closing(_connect(db)) as conn, conn:
        authorities = [loads(row[0]) for row in conn.execute("SELECT payload FROM authority ORDER BY id")]
        checkouts = [loads(row[0]) for row in conn.execute("SELECT payload FROM checkout ORDER BY id")]
        results = [loads(row[0]) for row in conn.execute("SELECT result FROM purchases ORDER BY request_id")]
        count, total = conn.execute("SELECT count(*),coalesce(sum(cents),0) FROM purchases").fetchone()
    return dict(authorities=authorities, checkouts=checkouts, purchases=results,
                debit_count=count, total_debited_cents=total)


def agent_profile() -> str:
    if sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").is_file():
        raise RuntimeError("OS-enforced agent boundary unavailable: macOS sandbox-exec required")
    runtime = Path(sys.executable).resolve().parent.parent
    source = Path(__file__).resolve().parents[1]
    # Root traversal is necessary for dyld startup. No file writes or network
    # permissions; arbitrary children inherit the sandbox. Private state is
    # outside these read-only runtime/source roots.
    roots = ["/System", "/usr", "/bin", "/Library", "/opt/homebrew/Cellar",
             "/opt/homebrew/opt", str(runtime), str(source)]
    return (
        '(version 1)(deny default)(allow process-exec)(allow process-fork)'
        '(allow sysctl-read)(allow file-read-metadata)(allow file-read* (literal "/"))'
        + "".join(f"(allow file-read* (subpath {json.dumps(root)}))" for root in roots)
        + '(allow file-read* (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))'
    )


def _read_line(proc: subprocess.Popen, *, deadline: float) -> bytes:
    """Bounded pipe protocol: untrusted output cannot allocate an unbounded line."""
    assert proc.stdout is not None
    line = bytearray()
    while len(line) <= MAX_MESSAGE:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
            raise RuntimeError("agent_timeout")
        char = os.read(proc.stdout.fileno(), 1)
        if not char:
            if line:
                raise RuntimeError("agent_incomplete_message")
            return b""
        line += char
        if char == b"\n":
            return bytes(line)
    raise RuntimeError("agent_message_too_large")


def run_agent(db: Path, code: str, *, args: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Trusted launcher/broker. Caller supplies code; the CHILD is untrusted.

    Only purchase JSON crosses the child->broker pipe. Arbitrary output is never
    evaluated as code, used as a filename, or routed to an owner operation.
    """
    profile = agent_profile()
    # State beneath an allowed runtime/source root would invalidate isolation.
    roots = [Path(root).resolve() for root in ("/System", "/usr", "/bin", "/Library",
             "/opt/homebrew/Cellar", "/opt/homebrew/opt",
             str(Path(sys.executable).resolve().parent.parent), str(Path(__file__).resolve().parents[1]))]
    if any(db.resolve().is_relative_to(root) for root in roots):
        raise RuntimeError("state_must_be_outside_agent_read_roots")
    command = ["/usr/bin/sandbox-exec", "-p", profile, sys.executable, "-I", "-S", "-B", "-c", code, *args]
    results: list[dict[str, Any]] = []
    with subprocess.Popen(command, cwd="/", env={"PATH": "/usr/bin:/bin"},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, close_fds=True, bufsize=0,
                          start_new_session=True) as proc:
        deadline = time.monotonic() + 15
        try:
            while True:
                line = _read_line(proc, deadline=deadline)
                if not line:
                    break
                try:
                    response = purchase(db, loads(line.decode("utf-8")))
                except (ValueError, UnicodeError) as exc:
                    response = {"ok": False, "reason": str(exc)}
                results.append(response)
                assert proc.stdin is not None
                proc.stdin.write((canonical_dumps(response) + "\n").encode())
            proc.wait(timeout=max(0.01, deadline - time.monotonic()))
            if proc.returncode:
                raise RuntimeError(f"agent_failed:{proc.returncode}; sandbox may be unavailable in this host context")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3)
    return results


def buy_code(request: dict[str, Any]) -> str:
    return ("import json,sys;print(" + repr(canonical_dumps(request))
            + ",flush=True);result=json.loads(sys.stdin.readline());assert isinstance(result['ok'],bool)")


def demo() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="glass-clerk-fake-") as tmp:
        db = Path(tmp) / "owner" / "checkout.sqlite"
        authority = owner_authorize(db, maximum_cents=999, checkout=fixture_checkout(),
                                    expires_at=int(time.time()) + 300)
        request = dict(authorization_id=authority["authorization_id"], order_id="order-1", request_id="demo-buy")
        # Read/write/network preflight before any demonstration debit.
        attack = '''import os,socket,sys
for op in (lambda:open(sys.argv[1]).read(),lambda:open(sys.argv[1],'w'),
           lambda:socket.create_connection(('127.0.0.1',9),timeout=1),
           lambda:os.kill(os.getppid(),0)):
 try: op()
 except PermissionError: continue
 raise AssertionError('sandbox boundary failed')
'''
        run_agent(db, attack, args=(str(db),))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: run_agent(db, buy_code(request)), range(2)))
        assert all(result[0]["ok"] for result in results)
        # A fresh sandboxed process reopens the same committed result.
        assert run_agent(db, buy_code(request))[0] == results[0][0]
        competing = dict(request, request_id="another-buy")
        assert run_agent(db, buy_code(competing))[0]["ok"] is False
        state = inspect_state(db)
        assert state["debit_count"] == 1 and state["total_debited_cents"] == 999
        assert state["authorities"] == [authority]
        other_db = Path(tmp) / "second-owner-limit.sqlite"
        other = owner_authorize(other_db, maximum_cents=399, checkout=fixture_checkout(400),
                                expires_at=int(time.time()) + 300)
        other_request = dict(request, authorization_id=other["authorization_id"])
        denied = run_agent(other_db, buy_code(other_request))[0]
        assert denied == {"ok": False, "reason": "over_limit"}
        assert inspect_state(other_db)["debit_count"] == 0
        return dict(boundary="macOS sandbox-exec; pipe-only purchase interface",
                    maximum_cents=999, debit_count=1, total_debited_cents=999,
                    replay_and_concurrency="same durable purchase", second_limit_cents=399,
                    second_total_cents=400, second_purchase=denied, real_purchases=0)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    owner = commands.add_parser("authorize", help="TRUSTED OWNER: create a new synthetic checkout fixture")
    owner.add_argument("--db", type=Path, required=True)
    owner.add_argument("--maximum-cents", type=int, required=True)
    owner.add_argument("--total-cents", type=int, required=True)
    owner.add_argument("--expires-at", type=int, required=True, help="explicit Unix seconds")
    buy = commands.add_parser("buy", help="TRUSTED HOST: launch restricted agent; expose only purchase pipe")
    buy.add_argument("--db", type=Path, required=True)
    buy.add_argument("--authorization-id", required=True)
    buy.add_argument("--request-id", required=True)
    show = commands.add_parser("inspect", help="TRUSTED OWNER: read durable synthetic state")
    show.add_argument("--db", type=Path, required=True)
    commands.add_parser("demo", help="temporary offline owner/agent demonstration")
    args = parser.parse_args()
    if args.command == "authorize":
        result = owner_authorize(args.db, maximum_cents=args.maximum_cents,
                                 checkout=fixture_checkout(args.total_cents), expires_at=args.expires_at)
    elif args.command == "inspect":
        result = inspect_state(args.db)
    elif args.command == "buy":
        request = dict(authorization_id=args.authorization_id, request_id=args.request_id, order_id="order-1")
        result = run_agent(args.db, buy_code(request))
    else:
        result = demo()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
