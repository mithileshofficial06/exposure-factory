"""Field validation helpers; every failure is 422 validation_failed."""
import re

from .errors import invalid

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def parse_version(text):
    """Return (major, minor, patch) or None when text is not a version."""
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in match.groups()) if match else None


def format_version(version):
    return "%d.%d.%d" % version


def obj(value, required, optional=()):
    """An object with exactly the allowed fields and all required ones."""
    if not isinstance(value, dict):
        raise invalid("an object is required")
    for key in value:
        if key not in required and key not in optional:
            raise invalid("unknown field %r" % key)
    for key in required:
        if key not in value:
            raise invalid("missing field %r" % key)
    return value


def integer(value, low, high=None, what="value"):
    if type(value) is not int or value < low or (high is not None and value > high):
        raise invalid("%s is out of range" % what)
    return value


def day(value):
    return integer(value, 0, what="day")


def pattern(value, regex, what):
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise invalid("%s is malformed" % what)
    return value


def ident(value, what="id"):
    return pattern(value, _ID, what)


def package_name(value):
    return pattern(value, _NAME, "package")


def version(value):
    parsed = parse_version(value)
    if parsed is None:
        raise invalid("version is malformed")
    return parsed


def token(value):
    if not isinstance(value, str) or not value:
        raise invalid("token must be a non-empty string")
    return value


def criticality(value):
    return integer(value, 1, 5, "criticality")


def windows(value):
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for item in value:
        integer(item, 0, 6, "window")
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def ranges(value):
    """Validated list of (introduced, fixed) version tuples (None = open)."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    parsed = []
    for item in value:
        obj(item, ("introduced", "fixed"))
        low = None if item["introduced"] is None else version(item["introduced"])
        high = None if item["fixed"] is None else version(item["fixed"])
        if low is not None and high is not None and not low < high:
            raise invalid("introduced must be older than fixed")
        parsed.append((low, high))
    return parsed
