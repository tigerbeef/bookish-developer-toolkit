"""Report renderers: text (default), JSON (versioned schema) and Markdown."""

from bookish_qa.reporting.data import (
    REPORT_SCHEMA_ID,
    REPORT_SCHEMA_VERSION,
    build_report,
    exit_code,
    is_failure,
)
from bookish_qa.reporting.json_report import render_json
from bookish_qa.reporting.markdown import render_markdown
from bookish_qa.reporting.text import render_text, sanitize

__all__ = [
    "REPORT_SCHEMA_ID",
    "REPORT_SCHEMA_VERSION",
    "build_report",
    "exit_code",
    "is_failure",
    "render_json",
    "render_markdown",
    "render_text",
    "sanitize",
]
