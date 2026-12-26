"""Reproduce the candidate export, including an optional stale second destination.

Use only on disposable files: both arguments are write destinations.
Coordinates in mm: X right, Y up, Z towards the rear, origin at the
outside lower left front corner. The air stops at the inner baffle.
"""
from itertools import product
import json
import os
import struct
import sys


AIR = ((18, 202), (18, 342), (18, 262))
INSERTS = {
    "baseline": None,
    "shelf": ((18, 202), (204, 222), (142, 262)),
    "crossover": ((60, 160), (18, 98), (222, 262)),
}


def triangles(variant):
    """Emit only exposed cell faces. A common grid prevents T-junctions."""
    block = INSERTS[variant]
    grid = [sorted(set(bounds + (block[i] if block else ())))
            for i, bounds in enumerate(AIR)]
    cells = set()
    for cell in product(*(range(len(axis) - 1) for axis in grid)):
        if not block or not all(lo <= grid[i][cell[i]] < hi
                                for i, (lo, hi) in enumerate(block)):
            cells.add(cell)

    for cell in sorted(cells):
        for axis, sign in product(range(3), (-1, 1)):
            normal = [0, 0, 0]
            normal[axis] = sign
            if tuple(c + n for c, n in zip(cell, normal)) in cells:
                continue
            corners = []
            for u, v in ((0, 0), (1, 0), (1, 1), (0, 1)):
                index = list(cell)
                index[axis] += int(sign > 0)
                index[(axis + 1) % 3] += u
                index[(axis + 2) % 3] += v
                corners.append(tuple(a[j] for a, j in zip(grid, index)))
            a, b, c, d = corners if sign > 0 else reversed(corners)
            yield normal, a, b, c
            yield normal, a, c, d


def cavity_stl(variant):
    faces = list(triangles(variant))
    header = struct.pack("<80sI", ("Capped air / mm / " + variant).encode("ascii"), len(faces))
    return header + b"".join(struct.pack("<12fH", *n, *a, *b, *c, 0)
                            for n, a, b, c in faces)


def main(draft, stale_dest=None):
    data = cavity_stl("shelf")
    for path in [draft] if stale_dest is None else [draft, stale_dest]:
        stage = "open"
        try:
            with open(path, "wb") as stream:
                stage = "write"
                stream.write(data)
        except OSError as error:
            # The sandbox client has no visible stderr. A failed export is
            # never a valid proposal; leave the diagnosis in the draft.
            with open(draft, "w", encoding="ascii") as stream:
                json.dump(dict(stage=stage, errno=error.errno, path=os.path.abspath(path)), stream)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
