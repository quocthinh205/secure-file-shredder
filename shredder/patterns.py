"""Overwrite pass definitions and standard sanitization profiles."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class OverwritePass:
    """Describes a single overwrite pass (fixed byte pattern or CSPRNG random bytes)."""

    name: str
    fixed_byte: Optional[int] = None  # None means cryptographically secure random bytes

    def generate_chunk(self, size: int) -> bytes:
        if self.fixed_byte is None:
            return os.urandom(size)
        return bytes([self.fixed_byte]) * size


PROFILES: Dict[str, List[OverwritePass]] = {
    "fast": [
        OverwritePass("random", None),
    ],
    "dod": [
        OverwritePass("zeros (0x00)", 0x00),
        OverwritePass("ones (0xFF)", 0xFF),
        OverwritePass("random", None),
    ],
    "dod7": [
        OverwritePass("zeros (0x00)", 0x00),
        OverwritePass("ones (0xFF)", 0xFF),
        OverwritePass("random", None),
        OverwritePass("pattern (0x96)", 0x96),
        OverwritePass("zeros (0x00)", 0x00),
        OverwritePass("ones (0xFF)", 0xFF),
        OverwritePass("random", None),
    ],
}


def build_pass_plan(
    profile: str = "dod",
    passes: Optional[int] = None,
    final_zero: bool = False,
) -> List[OverwritePass]:
    """Build an ordered list of overwrite passes from a preset profile or custom pass count."""
    plan: List[OverwritePass]

    if passes is not None:
        if passes < 1:
            raise ValueError("Number of passes must be >= 1.")
        plan = [OverwritePass(f"random #{i}", None) for i in range(1, passes + 1)]
    else:
        key = profile.lower()
        if key == "random":
            plan = [OverwritePass(f"random #{i}", None) for i in range(1, 4)]
        elif key in PROFILES:
            plan = list(PROFILES[key])
        else:
            valid = ", ".join(list(PROFILES.keys()) + ["random"])
            raise ValueError(f"Unknown profile '{profile}'. Choose from: {valid}.")

    if final_zero:
        plan.append(OverwritePass("final zeros (0x00)", 0x00))

    return plan
