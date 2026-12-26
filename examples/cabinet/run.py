"""Replay a staged handoff on disposable copies, using only Python and macOS."""
from collections import Counter
from contextlib import closing, contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
EXPORT = ROOT / "export_cavity.py"
WHEEL = ROOT / "vendor/glass_clerk-0.2.0rc3-py3-none-any.whl"
PIN = "965287782c777c8a70b996632026b097af505688cb3f45a98d69679e28426b06"
SANDBOX = "/usr/bin/sandbox-exec"
ORDINARY = """
(version 1)(allow default)
(deny file-write*)(allow file-write-data (literal (param "F")))
"""
CLI = """import sys
sys.path.insert(0, sys.argv.pop(1))
from glass_clerk.delivery import main
raise SystemExit(main())
"""
BASE = 184 * 324 * 244
EXPECTED = {"baseline": BASE, "shelf": BASE - 184 * 18 * 120, "crossover": BASE - 100 * 80 * 40}


class Difference(Exception):
    """The operation ran but the observed outcome differed."""


def need(ok, detail):
    if not ok:
        raise ValueError(detail)


def expect(ok, detail):
    if not ok:
        raise Difference(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def litres(data):
    """Binary STL, coordinates in mm. Each edge must also occur in reverse."""
    count, = struct.unpack_from("<I", data, 80)
    need(count and len(data) == 84 + 50 * count, "Bad STL length")
    edges = Counter()
    total = 0
    for face in struct.iter_unpack("<12x9f2x", data[84:]):
        a, b, c = face[:3], face[3:6], face[6:]
        edges.update(((a, b), (b, c), (c, a)))
        total += (a[0] * (b[1]*c[2] - b[2]*c[1]) +
                  a[1] * (b[2]*c[0] - b[0]*c[2]) +
                  a[2] * (b[0]*c[1] - b[1]*c[0]))
    need(all(a != b and n == edges[b, a] == 1 for (a, b), n in edges.items()),
         "Open, inconsistently wound or non-manifold STL edge")
    return total / 6_000_000


@contextmanager
def observe(path):
    flags = select.KQ_NOTE_WRITE | select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME
    with path.open("rb") as stream, closing(select.kqueue()) as queue:
        event = select.kevent(stream.fileno(), filter=select.KQ_FILTER_VNODE,
                              flags=select.KQ_EV_ADD, fflags=flags)
        queue.control([event], 0)
        events = []
        yield events
        events.extend(queue.control(None, 1, 0))


def run(*args, cwd=RESULTS, data=None):
    return subprocess.run(args, cwd=cwd, input=data, capture_output=True, env={}, timeout=75)


def detail(proc):
    return f"exit {proc.returncode}: {proc.stderr.decode(errors='replace').strip()}"


def clerk(python, *args):
    return run(python, "-I", "-S", "-B", "-c", CLI, WHEEL, *args)


def reply(proc, status):
    need(proc.returncode == 0, detail(proc))
    result = json.loads(proc.stdout)
    need(result.get("status") == status, f"Expected {status}: {result}")
    return result


def choose_python(control, shelf):
    # Some framework launchers exec a second binary not allowed by RC3.
    app = Path(sys.base_prefix) / "Resources/Python.app/Contents/MacOS/Python"
    failures = []
    for i, python in enumerate(dict.fromkeys([Path(sys.executable).resolve(), app.resolve()]), 1):
        if not python.is_file():
            continue
        job = control / f"probe-{i}"
        proc = clerk(python, "prepare", job, EXPORT)
        if proc.returncode:
            failures.append(f"{python.name}: {detail(proc)}")
            continue
        need(reply(proc, "prepared")["sha256"] == digest(shelf)
             and (job / "output").read_bytes() == shelf, "Incorrect control draft")
        print(f"RC3 prepare passed with {python.name} (probe {i}); same Python for all arms.")
        return python
    raise ValueError("RC3 control failed. Try standalone CPython or a framework build. "
                     + "; ".join(failures))


def export(python, arm, work, *stale):
    if arm == "glass-clerk":
        job = work / "job"
        return clerk(python, "prepare", job, EXPORT, *stale), job / "output"
    draft = work / "draft.stl"
    draft.touch(mode=0o600, exist_ok=False)
    prefix = [SANDBOX, "-D", f"F={draft}", "-p", ORDINARY] if arm == "ordinary" else []
    return (run(*prefix, python, "-I", "-S", "-B", "-", draft, *stale,
                cwd=work, data=EXPORT.read_bytes()), draft)


def promote(arm, target, draft, base, candidate, repeat=False):
    if arm == "ordinary":
        if target.read_bytes() != base:
            return "refused: base changed"
        if draft.read_bytes() != candidate:
            return "refused: draft changed"
    try:
        os.replace(draft, target)
    except FileNotFoundError:
        if repeat and not draft.exists():
            return "draft consumed"
        raise
    return "replaced"


def scenario(python, arm, case, models):
    work = RESULTS / arm / case
    work.mkdir(parents=True)
    target = work / "cavity.stl"
    job = work / "job"
    base, shelf = models["baseline"], models["shelf"]
    target.write_bytes(base)
    wrong = case == "wrong-path"
    edit = case == "edit"
    plain = arm == "unprotected"
    gc = arm == "glass-clerk"

    def readback(variant, events, changed):
        data = target.read_bytes()
        expect(data == models[variant], f"{target}: expected {variant}, got SHA-256 {digest(data)}")
        expect(bool(events) == changed, f"{target}: expected change={changed}, events={events}")
        return f"{variant:10} {litres(data):9.6f} L"

    with observe(target) as events:
        proc, draft = export(python, arm, work, *([target] if wrong else []))
    if wrong and not plain:
        if proc.returncode == 0:
            raise Difference(f"{arm}: stale destination export succeeded")
        need(proc.returncode == (2 if gc else 1), detail(proc))
        if gc:
            need(json.loads(proc.stderr).get("error") == "client or sandbox failed; no delivery",
                 detail(proc))
        diagnostic = draft.read_bytes()
        need(diagnostic and json.loads(diagnostic) ==
             dict(stage="open", errno=errno.EPERM, path=str(target)),
             f"Expected open EPERM on {target}, got {diagnostic[:400]!r}; {detail(proc)}")
        need(not (job / "ready").exists(), "Unexpected ready record after failed export")
        need(target.read_bytes() == base and not events, f"Denial not clean: events={events}")
        # Rule out ordinary file permissions without truncating or writing.
        os.close(os.open(target, os.O_WRONLY))
        return {"Wrong path": (readback("baseline", events, False), "BLOCKED BY SANDBOX")}

    need(proc.returncode == 0, detail(proc))
    need(draft.read_bytes() == shelf, f"Incorrect draft: {draft}")
    if wrong:
        # Stop here. No rename or approval has taken place.
        return {"Wrong path": (readback("shelf", events, True), "baseline lost before approval")}
    readback("baseline", events, False)
    if gc:
        need(reply(proc, "prepared")["sha256"] == digest(shelf), "Wrong prepared hash")
        with observe(target) as events:
            plan = reply(clerk(python, "review", job, target, "--replace"), "review")
        readback("baseline", events, False)
        need(plan["destination"] == str(target) and plan["previous_sha256"] == digest(base)
             and plan["sha256"] == digest(shelf), "Review does not match test approval")
        deliver = ("deliver", job, target, "--replace", "--approve", plan["approval"])

    if edit:
        target.write_bytes(models["crossover"])
        need(target.read_bytes() == models["crossover"], "Could not stage edit")

    rows = {}
    for repeat in ([False, True] if case == "approved" else [False]):
        refuse = repeat or (edit and not plain)
        with observe(target) as events:
            if gc:
                result = clerk(python, *deliver)
                if refuse:
                    reason = "already attempted" if repeat else "approval does not match review"
                    expect(result.returncode == 2 and json.loads(result.stderr).get("error", "").startswith(reason),
                           f"Expected {reason}; {detail(result)}")
                    outcome = "refused: already attempted" if repeat else "refused: approval mismatch"
                else:
                    expect(result.returncode == 0, detail(result))
                    reply(result, "matches")
                    need(target.read_bytes() == shelf, "Wrong delivered bytes")
                    check = reply(clerk(python, "check", job), "matches")
                    expect(check["actual_sha256"] == digest(shelf), "Wrong check hash")
                    outcome = "replaced; check matches"
            else:
                outcome = promote(arm, target, draft, base, shelf, repeat)
                expected = ("draft consumed" if repeat and plain else
                            "refused: base changed" if refuse else "replaced")
                expect(outcome == expected, f"{arm}: {outcome}, expected {expected}")
                if not edit:
                    expect(not draft.exists(), f"Rename did not consume {draft}")
        final = readback("crossover" if edit and refuse else "shelf", events, not refuse)
        label = "Repeat" if repeat else "During review" if edit else "Test approval"
        rows[label] = (final, "edit lost" if plain and edit else outcome)
    return rows


def main():
    print(f"{platform.system()} {platform.mac_ver()[0]} {platform.machine()}, "
          f"{platform.python_implementation()} {platform.python_version()}, Glass Clerk 0.2.0rc3")
    need(sys.version_info >= (3, 11) and sys.platform == "darwin", "Requires macOS and Python 3.11+")
    need(len(sys.argv) == 1, "Usage: python3 run.py")
    need(digest(WHEEL.read_bytes()) == PIN, "Wrong Glass Clerk wheel SHA-256")
    compile(EXPORT.read_bytes(), EXPORT.name, "exec")
    models = {}
    for variant, volume in EXPECTED.items():
        data = (ROOT / "cad" / variant / "cavity.stl").read_bytes()
        need(litres(data) == volume / 1e6, f"Unexpected {variant} cavity volume")
        models[variant] = data
    probe = run(SANDBOX, "-p", "(version 1)(allow default)", "/usr/bin/true", cwd=ROOT)
    need(not probe.returncode, "Cannot start sandbox-exec. Use an ordinary Terminal, not a nested "
         f"sandbox. {detail(probe)}")
    RESULTS.mkdir(mode=0o700)
    gc_control = RESULTS / "glass-clerk/control"
    gc_control.mkdir(parents=True)
    python = choose_python(gc_control, models["shelf"])
    rows = {}
    for arm in ("glass-clerk", "ordinary", "unprotected"):
        if arm == "ordinary":
            control = RESULTS / arm / "control"
            control.mkdir(parents=True)
            proc, draft = export(python, arm, control)
            need(not proc.returncode and draft.read_bytes() == models["shelf"],
                 f"Ordinary control failed: {detail(proc)}")
        rows[arm] = {}
        for case in ("wrong-path", "approved", "edit"):
            rows[arm].update(scenario(python, arm, case, models))
    print("Ordinary and Glass Clerk matched on all four final file outcomes.")
    print("Test approvals only. Repeat uses the same approval, not a new export.\n")
    for case in ("Wrong path", "Test approval", "During review", "Repeat"):
        for arm in ("unprotected", "ordinary", "glass-clerk"):
            final, outcome = rows[arm][case]
            print(f"{case:14} {arm:13} {final}  {outcome}")
    print("\nBoth denials: good control draft; open EPERM (1) on the exact target; no ready,")
    print("event or byte change; outside write-open succeeded. Inspect results/.")


if __name__ == "__main__":
    try:
        main()
    except Difference as error:
        print(f"DIFFERENT: {error}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, SyntaxError, KeyError, struct.error, subprocess.SubprocessError) as error:
        print(f"INCONCLUSIVE: {error}", file=sys.stderr)
        if RESULTS.exists():
            print("Keep results/ for inspection. Use a fresh copy or move results/ before retrying.",
                  file=sys.stderr)
        sys.exit(3)
