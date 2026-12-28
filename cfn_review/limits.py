"""An end for every review, whatever is in the templates."""

import signal
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

DEFAULT_SECONDS = 300
MOST_SECONDS = 86_400


class TooSlow(BaseException):
    """The review took longer than allowed."""


@contextmanager
def time_limit(seconds: int) -> Iterator[None]:
    """Zero means no limit. Windows has no alarm clock for programs, so there it does nothing."""
    if not seconds or not hasattr(signal, "SIGALRM"):
        yield
        return

    def stop(*_: Any) -> None:
        raise TooSlow

    before = signal.signal(signal.SIGALRM, stop)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)
