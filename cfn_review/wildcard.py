"""Compare a text with a pattern that has gaps, in a time that stays short for any pattern.

`.*a.*a.*a` in a regular expression tries every way to divide the text. With a long pattern from a
hostile template, that takes years. Here, each part takes the first place where it fits and keeps
it (an atomic group), which finds the same answer.
"""

import re
from collections.abc import Sequence
from functools import lru_cache


def in_order(parts: Sequence[str], text: str, any_case: bool = False, joker: str = "") -> bool:
    """Whether the text is these parts in this order, with anything or nothing between them.

    `joker` is a character in the parts that means any one character.
    """
    plain = len(parts) == 1 and not (joker and joker in parts[0])
    if plain and text.isascii() and parts[0].isascii():
        whole = parts[0]
        return text.lower() == whole.lower() if any_case else text == whole
    return re.fullmatch(_whole(tuple(parts), any_case, joker), text) is not None


@lru_cache(maxsize=4096)
def _whole(parts: tuple[str, ...], any_case: bool, joker: str) -> re.Pattern[str]:
    first, *others = [_expression(part, joker) for part in parts]
    if others:
        *middle, last = others
        first += "".join(f"(?>.*?{part})" for part in middle) + f".*{last}"
    flags = re.DOTALL | (re.IGNORECASE if any_case else 0)
    return re.compile(first, flags)


def _expression(part: str, joker: str) -> str:
    return ".".join(map(re.escape, part.split(joker))) if joker else re.escape(part)
