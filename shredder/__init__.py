"""Secure File Shredder - Multi-pass secure overwrite and deletion library."""

from .core import ShredResult, shred_directory, shred_file
from .patterns import PROFILES, OverwritePass, build_pass_plan

__all__ = [
    "PROFILES",
    "OverwritePass",
    "ShredResult",
    "build_pass_plan",
    "shred_file",
    "shred_directory",
]
