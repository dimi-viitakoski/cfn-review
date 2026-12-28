"""Colour and width for the texts that a person reads in the terminal.

The tool runs in a container, so the start script says what the terminal can do: FORCE_COLOR,
COLUMNS, in CFN_REVIEW_FOLDER the folder as the person typed it, and in CFN_REVIEW_COMMAND how the
person started it. Without them there is no colour and no limit, which is right for a file or
another program.
"""

import os
import sys
import textwrap
from pathlib import PurePosixPath

from cfn_review.model import Severity

STYLES = {
    "title": "1",
    "heading": "1;38;5;30",  # readable on black, white and purple
    "soft": "2",
    "good": "1;32",
    Severity.CRITICAL.value: "1;31",
    Severity.HIGH.value: "38;5;208",
    Severity.MEDIUM.value: "33",
    Severity.LOW.value: "2",
    Severity.INFO.value: "2",
}
SIGNS = {  # one column wide in every common font
    Severity.CRITICAL: "×",  # noqa: RUF001
    Severity.HIGH: "▲",
    Severity.MEDIUM: "◆",
    Severity.LOW: "●",
    Severity.INFO: "i",
}
WIDEST_TEXT = 100


def paint(text: str, style: str) -> str:
    """Only for texts that can't control the terminal themselves."""
    return f"\x1b[{STYLES[style]}m{text}\x1b[0m" if text and _colour() else text


def _colour() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return bool(os.environ.get("FORCE_COLOR")) or sys.stdout.isatty()


def width() -> int:
    """0 when nobody knows it."""
    columns = os.environ.get("COLUMNS", "")
    return int(columns) if columns.isascii() and columns.isdigit() and len(columns) < 5 else 0


def heading(text: str) -> str:
    """On a line as wide as the texts. Only the name when nobody knows the width, as in a file."""
    length = min(width() - 1, WIDEST_TEXT) - len(f"── {text} ")
    if length < 1:
        return paint(text, "heading")
    return f"{paint('──', 'soft')} {paint(text, 'heading')} {paint('─' * length, 'soft')}"


def wrapped(text: str) -> str:
    """Whole words on each line. A program gets the text in one line."""
    if not width():
        return text
    return textwrap.fill(text, max(20, min(width(), WIDEST_TEXT)), break_long_words=False)


def typed(file: str) -> str:
    """The file from the folder where the person is, so that an editor can open it."""
    folder = os.environ.get("CFN_REVIEW_FOLDER", "")
    return str(PurePosixPath(folder) / file) if folder else file


def started_as() -> str:
    """So that a person can copy a command that we show."""
    return os.environ.get("CFN_REVIEW_COMMAND") or "cfn-review"
