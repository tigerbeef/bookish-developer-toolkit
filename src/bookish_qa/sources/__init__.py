"""Inventory sources. A source only reads; it never writes, extracts or follows child links."""

from bookish_qa.sources.directory import DirSource

__all__ = ["DirSource"]
