"""Core multi-pass file overwriting, flushing, filename obfuscation, and deletion."""

from __future__ import annotations

import hashlib
import os
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from .patterns import OverwritePass, build_pass_plan

DEFAULT_CHUNK_SIZE = 65536  # 64 KiB
DEFAULT_RENAME_ROUNDS = 3


@dataclass
class ShredResult:
    """Summary of a single shredded file operation."""

    path: str
    size_bytes: int
    passes_completed: int
    pass_names: List[str] = field(default_factory=list)
    verified: bool = False
    deleted: bool = False
    dry_run: bool = False


def _sha256_file(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> bytes:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.digest()


def _overwrite_single_pass(
    fh,
    file_size: int,
    ow_pass: OverwritePass,
    chunk_size: int,
) -> None:
    """Overwrite an open binary file from byte 0 to file_size and flush to disk."""
    fh.seek(0)
    remaining = file_size
    while remaining > 0:
        to_write = min(chunk_size, remaining)
        fh.write(ow_pass.generate_chunk(to_write))
        remaining -= to_write
    fh.flush()
    os.fsync(fh.fileno())


def _verify_fixed_byte(fh, file_size: int, expected_byte: int, chunk_size: int) -> bool:
    """Verify every byte in the file matches expected_byte."""
    fh.seek(0)
    remaining = file_size
    while remaining > 0:
        to_read = min(chunk_size, remaining)
        data = fh.read(to_read)
        if len(data) != to_read or data != bytes([expected_byte]) * to_read:
            return False
        remaining -= to_read
    return True


def _obfuscate_and_unlink(path: Path, rename_rounds: int = DEFAULT_RENAME_ROUNDS) -> None:
    """Rename file multiple times with random hex names before unlinking to obscure metadata."""
    current = path
    parent = path.parent
    name_len = max(12, min(len(path.name), 32))

    for _ in range(max(0, rename_rounds)):
        candidate = parent / secrets.token_hex(name_len // 2 + 1)
        while candidate.exists():
            candidate = parent / secrets.token_hex(name_len // 2 + 1)
        current.rename(candidate)
        current = candidate

    current.unlink()


def shred_file(
    target: str | Path,
    profile: str = "dod",
    passes: Optional[int] = None,
    final_zero: bool = False,
    verify: bool = False,
    delete: bool = True,
    obfuscate_name: bool = True,
    force: bool = False,
    dry_run: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    on_pass: Optional[Callable[[int, int, OverwritePass], None]] = None,
) -> ShredResult:
    """Securely overwrite a single file across multiple passes and optionally delete it."""
    path = Path(target)

    if path.is_symlink():
        raise ValueError(
            f"Refusing to follow symbolic link for safety: {path}. Remove the symlink manually if intended."
        )
    if not path.exists():
        raise FileNotFoundError(f"Target file not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Target is a directory (use recursive mode): {path}")

    plan = build_pass_plan(profile=profile, passes=passes, final_zero=final_zero)
    file_size = path.stat().st_size

    if dry_run:
        return ShredResult(
            path=str(path),
            size_bytes=file_size,
            passes_completed=0,
            pass_names=[p.name for p in plan],
            verified=False,
            deleted=False,
            dry_run=True,
        )

    # Check writability; optionally relax read-only attribute if force=True
    if not os.access(path, os.W_OK):
        if not force:
            raise PermissionError(
                f"File is read-only or not writable: {path}. Pass --force to override permissions."
            )
        current_mode = path.stat().st_mode
        path.chmod(current_mode | stat.S_IWRITE)

    original_hash = _sha256_file(path, chunk_size=chunk_size) if (verify and file_size > 0) else None
    verified_ok = False

    with path.open("r+b") as fh:
        total_passes = len(plan)
        for idx, ow_pass in enumerate(plan, start=1):
            if file_size > 0:
                _overwrite_single_pass(fh, file_size, ow_pass, chunk_size=chunk_size)
            if on_pass is not None:
                on_pass(idx, total_passes, ow_pass)

        if verify:
            last_pass = plan[-1]
            if file_size == 0:
                verified_ok = True
            elif last_pass.fixed_byte is not None:
                verified_ok = _verify_fixed_byte(fh, file_size, last_pass.fixed_byte, chunk_size)
            else:
                fh.seek(0)
                digest = hashlib.sha256()
                while True:
                    chunk = fh.read(chunk_size)
                    if not chunk:
                        break
                    digest.update(chunk)
                verified_ok = digest.digest() != original_hash

            if not verified_ok:
                raise RuntimeError(f"Post-overwrite verification failed for: {path}")

        if delete:
            fh.seek(0)
            fh.truncate(0)
            fh.flush()
            os.fsync(fh.fileno())

    if delete:
        if obfuscate_name:
            _obfuscate_and_unlink(path)
        else:
            path.unlink()

    return ShredResult(
        path=str(path),
        size_bytes=file_size,
        passes_completed=len(plan),
        pass_names=[p.name for p in plan],
        verified=verified_ok,
        deleted=delete,
        dry_run=False,
    )


def shred_directory(
    directory: str | Path,
    profile: str = "dod",
    passes: Optional[int] = None,
    final_zero: bool = False,
    verify: bool = False,
    delete: bool = True,
    obfuscate_name: bool = True,
    force: bool = False,
    dry_run: bool = False,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> List[ShredResult]:
    """Recursively shred all regular files inside a directory and remove empty subdirectories."""
    root = Path(directory)
    if root.is_symlink():
        raise ValueError(f"Refusing to follow symbolic link directory: {root}")
    if not root.exists():
        raise FileNotFoundError(f"Directory not found: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Not a directory: {root}")

    results: List[ShredResult] = []
    # Walk bottom-up so subdirectories can be removed after files inside are shredded
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        current_dir = Path(dirpath)
        for fname in filenames:
            fpath = current_dir / fname
            if fpath.is_symlink():
                continue
            res = shred_file(
                fpath,
                profile=profile,
                passes=passes,
                final_zero=final_zero,
                verify=verify,
                delete=delete,
                obfuscate_name=obfuscate_name,
                force=force,
                dry_run=dry_run,
                chunk_size=chunk_size,
            )
            results.append(res)

        if delete and not dry_run:
            # Remove emptied subdirectories (skip if symlinks or non-empty)
            try:
                current_dir.rmdir()
            except OSError:
                pass

    return results
