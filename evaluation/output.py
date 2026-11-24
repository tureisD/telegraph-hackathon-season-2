"""Validated output destinations and atomic report publication.

Repair card N: a private diagnostics export must never be able to replace the
public report, and no output may replace one of its own inputs.  The empirical
CLI previously compared output arguments with :class:`pathlib.Path` equality,
so ``sub/../public.json``, a differently spelled destination, a hardlink or a
symlink could slip past the check and the manifest could be overwritten by the
report writer.

This module owns the file-handling boundary for ``tools.evaluate``:

* :func:`validate_output_layout` compares *resolved* destinations with every
  other destination and with the protected inputs (manifest, model artifact
  and the whole state directory).  Existing paths are additionally compared
  with :func:`os.path.samefile` so hardlinks and symlinks are rejected even
  when their lexical names differ, including a hardlink outside the state tree
  that aliases the pointer, a snapshot or the writer lock.  Two destinations
  are also rejected when either resolved path is an ancestor of the other:
  writing one would require creating it as a directory before the other could
  be written beneath it.  It performs no write, directory creation or
  truncation.
* :func:`publish_outputs_atomically` writes every payload to a unique
  temporary sibling, flushes and fsyncs it, and only then calls
  :func:`os.replace`.  A failure while staging removes all temporary files and
  leaves every destination untouched.  When several outputs are published,
  the caller supplies them in replacement order; the CLI passes the private
  diagnostics first and the public report last so a failed second replacement
  never leaves a new public success artifact.

``write_report`` in :mod:`evaluation.report` remains for callers that assemble
reports in-process.  It is not used by the CLI's publication path.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Sequence

__all__ = [
    "OutputLayoutError",
    "publish_outputs_atomically",
    "validate_output_layout",
]

#: Temporary siblings use a fixed prefix that names neither destination nor
#: private content; ``mkstemp`` supplies the unique suffix.
_TEMP_PREFIX = ".telegraph-evaluate-"
_TEMP_SUFFIX = ".tmp"


class OutputLayoutError(ValueError):
    """A destination aliases another output or a protected input.

    ``reason`` is a small stable category for tests and sanitized CLI output.
    ``str(error)`` names only argument roles, never a path or manifest value.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _resolved(path: Path) -> Path:
    """Return the absolute real path without requiring the leaf to exist."""

    try:
        return Path(os.path.realpath(os.fspath(path)))
    except OSError as exc:  # pragma: no cover - defensive on exotic platforms
        raise OutputLayoutError(
            "output_path_unresolvable",
            "an output or input path could not be resolved; no file was written",
        ) from exc


def _key(path: Path) -> str:
    """Platform-normalized identity key (case-insensitive on Windows)."""

    return os.path.normcase(os.fspath(path))


def _same_existing_file(left: Path, right: Path) -> bool:
    try:
        return os.path.samefile(left, right)
    except (OSError, ValueError):
        # At least one path is absent, or the platform has no file identity.
        return False


def _contains(parent: Path, child: Path) -> bool:
    """True when ``child`` is ``parent`` or below it, after resolution."""

    parent_key = _key(parent)
    child_key = _key(child)
    try:
        return os.path.commonpath([parent_key, child_key]) == parent_key
    except ValueError:
        # Different drives on Windows cannot share a path prefix.
        return False


def validate_output_layout(
    *,
    outputs: Sequence[tuple[str, str | Path]],
    protected_files: Sequence[tuple[str, str | Path]] = (),
    protected_directories: Sequence[tuple[str, str | Path]] = (),
) -> None:
    """Reject aliased destinations and input/output collisions before writing.

    ``outputs`` and ``protected_files`` are ``(argument_role, path)`` pairs.
    ``protected_directories`` protects every file beneath a directory (the
    state store's pointer, snapshots and lock files).  Roles are safe to echo;
    the function never puts a path value into its error message.

    Checks, in order:

    1. Every destination must name a file, not an existing directory.
    2. Two destinations must not resolve to the same path or, when both exist,
       the same file (hardlink/symlink identity), and neither resolved path may
       be an ancestor of the other.  A nested layout would require creating one
       destination as a directory before writing the other beneath it.
    3. A destination must not resolve to, or be the same existing file as, a
       protected input file.
    4. A destination must not be the protected directory or a descendant, or
       an existing hardlink/symlink alias of a file inside it.

    The function is read-only: it does not create parent directories, open a
    writer or truncate a destination.
    """

    if not outputs:
        raise ValueError("at least one output destination is required")

    checked: list[tuple[str, Path]] = []
    for role, value in outputs:
        destination = Path(value)
        resolved = _resolved(destination)
        if destination.is_dir() or resolved.is_dir():
            raise OutputLayoutError(
                "output_is_directory",
                f"{role} must name a file, not a directory; no file was written",
            )
        key = _key(resolved)
        for other_role, other_resolved in checked:
            if key == _key(other_resolved) or _same_existing_file(
                resolved, other_resolved
            ):
                raise OutputLayoutError(
                    "output_collision",
                    f"{role} and {other_role} resolve to the same file; the "
                    "public report and reviewer diagnostics must be "
                    "independent; no file was written",
                )
            if _contains(resolved, other_resolved) or _contains(
                other_resolved, resolved
            ):
                raise OutputLayoutError(
                    "output_layout",
                    f"output_collision: {role} and {other_role} must not be "
                    "nested; one destination path is an ancestor of the "
                    "other; no file was written",
                )
        checked.append((role, resolved))

    for file_role, value in protected_files:
        input_path = Path(value)
        input_resolved = _resolved(input_path)
        input_key = _key(input_resolved)
        for role, resolved in checked:
            if _key(resolved) == input_key or _same_existing_file(
                resolved, input_resolved
            ):
                raise OutputLayoutError(
                    "output_input_collision",
                    f"{role} must not replace its input ({file_role}); "
                    "no file was written",
                )

    for dir_role, value in protected_directories:
        directory = _resolved(Path(value))
        for role, resolved in checked:
            if _contains(directory, resolved):
                raise OutputLayoutError(
                    "output_inside_protected_directory",
                    f"{role} must not be inside the protected {dir_role} "
                    "tree; no file was written",
                )
        existing_outputs = [
            (role, resolved) for role, resolved in checked if resolved.exists()
        ]
        if not existing_outputs or not directory.is_dir():
            continue
        try:
            protected_entries = tuple(
                entry for entry in directory.rglob("*") if entry.is_file()
            )
        except OSError:
            protected_entries = ()
        for role, resolved in existing_outputs:
            for entry in protected_entries:
                if _same_existing_file(resolved, entry):
                    raise OutputLayoutError(
                        "output_input_collision",
                        f"{role} aliases a file in the protected {dir_role} "
                        "tree; no file was written",
                    )


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _stage_output(destination: Path, text: str) -> Path:
    """Write one complete payload to a unique temporary sibling."""

    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        prefix=_TEMP_PREFIX,
        suffix=_TEMP_SUFFIX,
        dir=os.fspath(destination.parent),
    )
    temporary = Path(name)
    try:
        with os.fdopen(
            descriptor, "w", encoding="utf-8", newline="\n"
        ) as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        _unlink_quietly(temporary)
        raise
    return temporary


def publish_outputs_atomically(
    outputs: Sequence[tuple[str | Path, str]],
) -> None:
    """Publish complete payloads by atomic replacement of their destinations.

    All payloads are staged before the first replacement.  A staging failure
    removes every temporary sibling and leaves every destination byte-for-byte
    unchanged.  Replacements happen in the supplied order; a replacement
    failure removes the remaining temporary files and re-raises.  Outputs
    already replaced in that call are complete files, never partial writes.

    The caller must run :func:`validate_output_layout` first.
    """

    if not outputs:
        raise ValueError("at least one output is required")

    staged: list[tuple[Path, Path]] = []
    try:
        for value, text in outputs:
            destination = Path(value)
            staged.append((destination, _stage_output(destination, text)))
        for destination, temporary in staged:
            os.replace(temporary, destination)
    except BaseException:
        for _, temporary in staged:
            _unlink_quietly(temporary)
        raise
