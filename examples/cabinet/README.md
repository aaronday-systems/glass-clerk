# File delivery example: a loudspeaker cabinet

This example uses the later Glass Clerk delivery experiment, bundled here as a standalone 0.2.0rc3 wheel. It doesn't install or run the 0.1.1 form checker. The exporter is restricted to writing a draft. A separate process replaces the file your analysis reads only after approval. If the exporter can write there directly, a stray save can erase the baseline before anyone reviews the draft.

In this staged example, an unprotected exporter writes a draft of a loudspeaker cabinet with a new shelf, then saves a second copy to an old path: `cavity.stl`, the baseline. The filename and bounding box stay the same, but the cabinet now holds **397.44 cm³ less air**. Compare the shelf with that “baseline” and you're comparing it with itself.

Run the same export three ways on a Mac: unprotected Python, a sandbox with two file checks, and Glass Clerk. **The sandbox and checks left the same file at the analysis path as Glass Clerk in all four cases.** Both blocked the stray write and preserved a separate edit made during review. Aaron Day had already [frozen Glass Clerk on 22 December 2026](DESIGN_LOG.md) after an earlier trial.

## Run it on a Mac

Extract the ZIP to a local, writable folder. In a regular Terminal, from the folder containing this README:

```sh
shasum -a 256 -c SHA256SUMS && python3 run.py
```

Requires Python 3.11+ and macOS with `/usr/bin/sandbox-exec`. No pip, FreeCAD, network or model account needed.

If `python3` is Apple's 3.9.6, it's too old. On Apple silicon with Homebrew Python, try `/opt/homebrew/bin/python3 run.py`. The original comparison ran on macOS 15.7.9 (Apple silicon) with Homebrew 3.11.15 and 3.14.7, python.org 3.12.0 and standalone CPython 3.11.15. Our pyenv 3.11.11 build failed the sandbox launch check.

The script works on disposable copies in a new `results/` directory. It won't overwrite a previous run. For another run, extract a fresh copy.

If `shasum` reports a checksum mismatch, the command exits 1 **before the test starts**. Once `run.py` starts, exit 0 means the observations matched the table below, 1 means `DIFFERENT`, and 3 means `INCONCLUSIVE`.

## Which file was left at the analysis path?

| Test | Unprotected Python | Ordinary sandbox + checks | Glass Clerk |
|---|---|---|---|
| Second save targets the analysis file | **Shelf** before approval | Baseline; write blocked | Baseline; write blocked |
| Draft goes to the right path, then gets test approval | Shelf | Shelf | Shelf |
| Crossover added after review, before replacement | **Shelf** overwrites edit | Crossover | Crossover |
| Try the same replacement again | Shelf; draft gone | Shelf; refused because the target is no longer the baseline | Shelf; refused because the job was already attempted |

The repeat uses the same approval, without a new export. For a direct check, compare the intervening edit with the two surviving files. Both commands should be silent and exit 0:

```sh
cmp cad/crossover/cavity.stl results/ordinary/edit/cavity.stl
cmp cad/crossover/cavity.stl results/glass-clerk/edit/cavity.stl
```

A failed launch doesn't count as a blocked write. For each protected method, the runner first verifies a successful draft under the same restrictions. In the wrong-path case the [exporter](export_cavity.py#L58-L71) replaces the draft with a JSON diagnostic, even in the file named `draft.stl`:

- `results/ordinary/wrong-path/draft.stl`
- `results/glass-clerk/wrong-path/job/output`

The [runner](run.py#L164-L181) checks for `"stage": "open"`, `"errno": 1` (`EPERM`) and the exact target path. It checks that the target still opens for writing outside the sandbox, that its bytes are unchanged and that it observed no write, delete or rename event.

## When the ordinary approach is enough

Use a [sandbox profile](run.py#L21-L24) to let the exporter write only its draft. [Before renaming the draft into place](run.py#L131-L138), check that the draft and the current destination still match the two files you reviewed. If you already do both, these results give no reason to add Glass Clerk. A comparison alone comes too late if the exporter can write straight to the analysis path.

Glass Clerk keeps the proposed bytes and a record of the attempt. A separate process can then check what's at the destination without trying the write again. Inspect `results/glass-clerk/approved/job/`: `output` is the proposed mesh, `ready` identifies it and `attempt` records the replacement plan. An attempt isn't proof of success.

The runner uses the original Glass Clerk RC3 wheel directly. Its bundled metadata describes the delivery component, not this exercise. Read the actual controller without installing it:

```sh
unzip -p vendor/glass_clerk-0.2.0rc3-py3-none-any.whl glass_clerk/delivery.py | less
```

## Inspect the geometry

![Cabinet baffle and sections through the baseline, shelf and crossover variants](cad/drawing.svg)

[Drawing](cad/drawing.svg) · [Dimensions and calculations](expected.txt) · [CAD source](cad/make_cad.py) · [Exporter](export_cavity.py) · [Runner](run.py)

In each of [baseline](cad/baseline/), [shelf](cad/shelf/) and [crossover](cad/crossover/), `cabinet.step` contains the cabinet and a solid labelled **Capped air** (the largest solid). The STL represents only that air. The exporter builds the mesh directly from dimensions, not by reading the STEP file. You can compare the STEP solid in a CAD viewer, the STL volume calculated by the runner and the arithmetic in `expected.txt`.

## What this tests

Coding agents built and ran this experiment with new geometry. The wrong path, intervening edit and approval are deliberate. The runner supplies a test decision, not an engineer's design approval. The volumes describe ideal cavities capped at the baffle, not finished net volumes or acoustic performance.

Glass Clerk's sandbox also restricts reads and denies network access. This experiment doesn't test either restriction. The runner [checks the destination](run.py#L214-L219) in a separate process after a normal delivery. It doesn't simulate a crash.

The edits happen in sequence. Neither protected method makes the check and the rename one atomic operation. The test doesn't cover racing writers. Apple's `sandbox-exec` is deprecated.

## Licence

Copyright (c) 2026 Aaron Day. The [MIT License](LICENSE) covers this entire example, including the scripts, documentation, drawing, STEP and STL files, and the bundled Glass Clerk 0.2.0rc3 wheel and its contents.
