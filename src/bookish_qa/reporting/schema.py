"""Access to the packaged JSON Schema of the report (``bookish-qa schema``)."""

from __future__ import annotations

from importlib import resources


def report_schema_text() -> str:
    """The version-1 report schema as shipped in the package (UTF-8 JSON text)."""
    return (
        resources.files("bookish_qa.reporting")
        .joinpath("report-v1.schema.json")
        .read_text(encoding="utf-8")
    )
