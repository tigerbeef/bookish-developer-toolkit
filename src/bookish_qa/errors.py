"""Exceptions raised by Bookish QA. Messages must never contain absolute local paths."""

from __future__ import annotations


class BookishError(Exception):
    """Base class for expected, user-facing errors."""


class InputError(BookishError):
    """The scan target is missing, unreadable, or of an unsupported kind."""


class LimitError(InputError):
    """A configured resource limit was exceeded; the scan was aborted."""
