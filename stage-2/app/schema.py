"""Field validation helpers; every failure is 422 validation_failed."""
import re

from . import versions
from .errors import invalid
from .packages import package_key

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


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


def ecosystem(value):
    if value not in versions.ECOSYSTEMS or not isinstance(value, str):
        raise invalid("ecosystem must be one of %s" % ", ".join(versions.ECOSYSTEMS))
    return value


def package_ref(body):
    """The (ecosystem, package key) a record names; no ecosystem means plain."""
    eco = ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    return eco, package_key(eco, package_name(body["package"]))


def version(eco, text):
    """Canonical key of a version of the ecosystem."""
    key = versions.parse(eco, text)
    if key is None:
        raise invalid("version is not a %s version" % eco)
    return key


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


def ranges(eco, value):
    """(keys, texts): the ranges as (introduced, fixed) canonical keys, and as published."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        raise invalid("ranges holds 1 to 10 ranges")
    keys, texts = [], []
    for item in value:
        obj(item, ("introduced", "fixed"))
        low = None if item["introduced"] is None else version(eco, item["introduced"])
        high = None if item["fixed"] is None else version(eco, item["fixed"])
        if low is not None and high is not None and not low < high:
            raise invalid("introduced must be older than fixed")
        keys.append((low, high))
        texts.append({"introduced": item["introduced"], "fixed": item["fixed"]})
    return keys, texts
