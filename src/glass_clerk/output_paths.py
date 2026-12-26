"""Preflight report destinations without opening any file for writing."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path


def validate_output_paths(
    outputs: Iterable[Path | None], *, inputs: Iterable[Path | None], when: str = "before execution",
) -> None:
    """Inputs may repeat; an output may alias neither an input nor another output."""
    destinations = [path for path in outputs if path is not None]
    if not destinations:
        return
    names: set[Path] = set()
    files: set[tuple[int, int]] = set()

    def remember(path: Path) -> bool:
        # Compare names even for future files, and device/inode for hard links.
        resolved = path.resolve()
        if resolved in names:
            return False
        names.add(resolved)
        try:
            info = resolved.stat()
        except FileNotFoundError:
            return True
        identity = (info.st_dev, info.st_ino)
        if identity in files:
            return False
        files.add(identity)
        return True

    try:
        for source in inputs:
            if source is not None:
                remember(source)
        for destination in destinations:
            if not remember(destination):
                raise ValueError(f"output must be distinct from inputs and other outputs {when}: {destination}")
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"cannot check output paths {when}: {exc}") from exc
