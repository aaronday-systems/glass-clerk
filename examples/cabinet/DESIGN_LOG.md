# Cabinet export design log

## 22 December 2026 — Freeze Glass Clerk

An editor can ask before saving a file and still miss a write made by a Python process it launched. Glass Clerk separated the two jobs: the generator could propose bytes, but a different process controlled where they went.

In an earlier export trial, restricting the generator to a workspace and comparing the draft before moving it solved the problem at hand. The earlier trial had not established a need for the extra dependency. Aaron Day froze the project. The [delivery wheel](vendor/glass_clerk-0.2.0rc3-py3-none-any.whl) is the original build.

## 25 December 2026 — Test the simpler alternative too

The first cabinet write-up required private meshes and a separate installation. A reader could inspect the result but couldn't reproduce it. This experiment uses [new cabinet dimensions](expected.txt) and an [exporter](export_cavity.py) that makes the same proposed change in all three runs. It doesn't reproduce the earlier cabinet's dimensions or measurements.

The [comparison](run.py) gives ordinary Python both controls: restrict writes while exporting, then compare both files before renaming. Without the first, the baseline can disappear before review. Without the second, a perfectly good draft can replace a newer revision.

On the test Mac both guarded paths preserved the same files. One difference you can inspect: after a successful rename the ordinary draft is gone, while Glass Clerk keeps a proposal and an attempt record. If the controller stops after recording an attempt, a new process can check the destination instead of blindly retrying. This exercise runs that check after a normal delivery; it doesn't induce a crash. It doesn't test concurrent writers or establish a need to restart development.

## 25 December 2026 — Lead with the decision

The [README](README.md) now explains how a draft can destroy its own comparison baseline and why the [ordinary controls](run.py#L131-L138) were enough in this test. It points readers to the blocked writes and distinguishes the normal delivery check from crash recovery. The result concerns the files left on disk, not equivalence of the two sandboxes. No code or test changed.

## 25 December 2026 — Permission to run the example

The original terms covered the whole comparison, including the original wheel and cabinet geometry. Readers could inspect and run all three paths without a separate grant for those files. Those terms were superseded on 27 December.

## 25 December 2026 — Keep the project name

The [cabinet comparison](README.md) is an example of Glass Clerk, not a separate product. The package and licence use the project name. The code, geometry and licence terms are unchanged.


## 25 December 2026 — Include the comparison as an example

The cabinet now sits beside the vendor example. This comparison tests only the later delivery component, not the form rules or command gate. The original controller wheel, runner, exporter, CAD files and licence are unchanged. The example runs without the rest of the repository.


## 27 December 2026 — Keep the comparison reproducible under MIT

The [MIT License](LICENSE) now covers the complete example, including the CAD files and the [original wheel](vendor/glass_clerk-0.2.0rc3-py3-none-any.whl) and its contents. Keeping the same wheel preserves the build checked by the [runner](run.py). Only the licence and documentation entries changed in [SHA256SUMS](SHA256SUMS). This changes reuse terms, not the experimental results.
