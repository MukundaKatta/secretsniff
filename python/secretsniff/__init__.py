"""Source-code secret scanner."""

from __future__ import annotations

from collections.abc import Sequence
from importlib import metadata
from typing import Final

from secretsniff._native import Finding, SecretsniffError
from secretsniff._native import Scanner as _NativeScanner


def _read_version() -> str:
    try:
        return metadata.version("secretsniff")
    except metadata.PackageNotFoundError:
        return "0.0.0"


__version__: Final[str] = _read_version()

__all__ = ["Finding", "Scanner", "SecretsniffError", "__version__"]


class Scanner:
    """Source-code secret scanner."""

    def __init__(
        self,
        *,
        min_entropy: float = 4.5,
        min_entropy_length: int = 32,
        include_high_entropy: bool = True,
    ) -> None:
        self._inner = _NativeScanner(
            min_entropy=min_entropy,
            min_entropy_length=min_entropy_length,
            include_high_entropy=include_high_entropy,
        )

    def scan(self, source: str) -> list[Finding]:
        """Scan one source string and return findings in source order."""
        return list(self._inner.scan(source))

    def scan_many(self, sources: Sequence[str], *, parallel: bool = False) -> list[list[Finding]]:
        """Bulk scan. With `parallel=True`, distributes across rayon."""
        raw = self._inner.scan_many(list(sources), parallel=parallel)
        return [list(row) for row in raw]

    def __repr__(self) -> str:
        return repr(self._inner)
