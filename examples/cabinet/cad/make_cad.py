"""Optional rebuild: run with FreeCAD's Python modules and a NEW output directory.

Coordinates in mm: X right, Y up, Z back. This is a separate solid model
of the design, not an STL import. The delivered exporter needs no FreeCAD.
"""
import math
from pathlib import Path
import runpy
import sys

import FreeCAD
import Import
import Mesh
import Part


def box(x, y, z, width, height, depth):
    return Part.makeBox(width, height, depth, FreeCAD.Vector(x, y, z))


def cabinet(variant):
    baffle = box(0, 0, 0, 220, 360, 18)
    for y, radius in [(122, 63), (278, 38)]:
        bore = Part.makeCylinder(radius, 20, FreeCAD.Vector(110, y, -1))
        baffle = baffle.cut(bore)
    parts = {
        "Baffle": baffle,
        "Back": box(0, 0, 262, 220, 360, 18),
        "Left": box(0, 0, 18, 18, 360, 244),
        "Right": box(202, 0, 18, 18, 360, 244),
        "Floor": box(18, 0, 18, 184, 18, 244),
        "Top": box(18, 342, 18, 184, 18, 244),
    }
    air = box(18, 18, 18, 184, 324, 244)
    if variant == "shelf":
        parts["Shelf"] = box(18, 204, 142, 184, 18, 120)
        air = air.cut(parts["Shelf"])
    elif variant == "crossover":
        parts["Crossover"] = box(60, 18, 222, 100, 80, 40)
        air = air.cut(parts["Crossover"])
    elif variant != "baseline":
        raise ValueError(variant)
    parts["Capped air"] = air
    return parts


def write_step(parts, path):
    doc = FreeCAD.newDocument("Cabinet")
    try:
        for label, shape in parts.items():
            obj = doc.addObject("Part::Feature", "Component")
            obj.Label = label
            obj.Shape = shape.Solids[0]
        doc.recompute()
        Import.export(doc.Objects, str(path))
    finally:
        FreeCAD.closeDocument(doc.Name)
    # Keep the exporter timestamp and schema, not host-specific metadata.
    text = path.read_bytes()
    start = text.index(b"FILE_NAME(")
    end = text.index(b"FILE_SCHEMA(", start)
    stamp = text[start:end].split(b"'")[3]
    header = b"FILE_NAME('cabinet.step','" + stamp + b"',(''),(''),'OCCT','FreeCAD','');\n"
    path.write_bytes(text[:start] + header + text[end:])


def check(folder, expected, count):
    assembly = Part.read(str(folder / "cabinet.step"))
    solids = assembly.Solids
    mesh = Mesh.Mesh(str(folder / "cavity.stl"))
    if len(solids) != count or not all(s.isValid() and s.isClosed() for s in solids):
        raise ValueError("Invalid STEP assembly")
    if not mesh.isSolid() or mesh.hasNonManifolds() or mesh.hasSelfIntersections():
        raise ValueError("Invalid air mesh")
    air = max(solids, key=lambda solid: solid.Volume)
    # All parts together fill the outer box except the two through-holes.
    total = 220 * 360 * 280 - math.pi * (63**2 + 38**2) * 18
    if abs(sum(s.Volume for s in solids) - total) > 1:
        raise ValueError("Unexpected assembly volume")
    if max(abs(air.Volume - expected), abs(mesh.Volume - expected)) > 1:
        raise ValueError("Unexpected air volume")
    print(f"{folder.name}: STEP {air.Volume / 1e6:.6f} L, STL {mesh.Volume / 1e6:.6f} L")


def main(destination):
    exporter = Path(__file__).resolve().parents[1] / "export_cavity.py"
    cavity_stl = runpy.run_path(str(exporter))["cavity_stl"]
    gross = 184 * 324 * 244
    destination.mkdir()
    for name, loss in [("baseline", 0), ("shelf", 184 * 18 * 120), ("crossover", 100 * 80 * 40)]:
        folder = destination / name
        folder.mkdir()
        parts = cabinet(name)
        write_step(parts, folder / "cabinet.step")
        (folder / "cavity.stl").write_bytes(cavity_stl(name))
        check(folder, gross - loss, len(parts))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
