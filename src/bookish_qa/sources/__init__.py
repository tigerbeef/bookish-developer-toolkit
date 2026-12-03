"""Inventory sources. A source only reads; it never writes, extracts or follows child links."""

from __future__ import annotations

from typing import Protocol

from bookish_qa.models import Inventory
from bookish_qa.sources.directory import DirSource
from bookish_qa.sources.zip_source import ZipSource


class Source(Protocol):
    """Anything that can produce an :class:`Inventory` without modifying its input."""

    kind: str
    root_name: str

    def inventory(self) -> Inventory: ...


__all__ = ["DirSource", "Source", "ZipSource"]
