"""Version text of the four ecosystems, and the order each one keeps.

`parse(ecosystem, text)` returns a canonical key: two texts are the same version exactly
when their keys are equal, and the keys of one ecosystem sort in that ecosystem's order.
Keys of different ecosystems are never compared.
"""
import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64

_N = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (_N, _N, _N))
_IDENT = r"[0-9A-Za-z-]+"
_WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+%s(?:\.%s)*)?"
                   % (_N, _N, _N, _IDENT, _IDENT, _IDENT, _IDENT))
_NUMBER = re.compile(_N)
_HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                    % (_N, _N, _N, _N, _N))
_CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % _N)
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_DIGITS_TOO_LONG = re.compile(r"[0-9]{10}")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_CHAR_ORDER = {"~": -1, ".": 1000, "+": 1001}  # letters sort between the end of a run (0) and "."


def _plain(text):
    found = _PLAIN.fullmatch(text)
    return tuple(int(part) for part in found.groups()) if found else None


def _wren(text):
    found = _WREN.fullmatch(text)
    if not found:
        return None
    core = tuple(int(part) for part in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if not _NUMBER.fullmatch(identifier):
                return None
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text):
    found = _HERON.fullmatch(text)
    if not found:
        return None
    epoch, release, letter, letter_n, dotted, dotted_n = found.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()  # a shorter release counts as followed by zeros
    kind, n = (letter, letter_n) if letter else (dotted, dotted_n)
    return int(epoch or 0), tuple(numbers), _SUFFIX_RANK[kind], int(n or 0)


def _crane_part(text):
    runs = []
    for letters, digits in _RUNS.findall(text):
        if letters or digits:
            runs.append((tuple(_CHAR_ORDER.get(c, ord(c)) for c in letters) + (0,), int(digits or 0)))
    runs.append(((0,), 0))  # the end of the part: what a shorter part is followed by
    return tuple(runs)


def _crane(text):
    found = _CRANE.fullmatch(text)
    if not found or _DIGITS_TOO_LONG.search(text):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(ecosystem, text):
    """The canonical key of a version, or None when text is not a version of the ecosystem."""
    if not isinstance(text, str) or len(text) > LONGEST or not text.isascii():
        return None
    return _parse(ecosystem, text)


@lru_cache(maxsize=200000)
def _parse(ecosystem, text):
    return _PARSERS[ecosystem](text)
