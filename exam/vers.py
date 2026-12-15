"""Reference implementation of the four version orders, written from the job text only."""
import re
from functools import cmp_to_key

NUM = r"(?:0|[1-9][0-9]{0,8})"


def _c(a, b):
    return (a > b) - (a < b)


# ---- plain
PLAIN = re.compile(r"\A(%s)\.(%s)\.(%s)\Z" % (NUM, NUM, NUM))


def plain_key(v):
    m = PLAIN.match(v)
    return None if not m else tuple(int(x) for x in m.groups())


# ---- wren
WREN = re.compile(r"\A(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z" % (NUM, NUM, NUM))


def wren_key(v):
    m = WREN.match(v)
    if not m:
        return None
    core = tuple(int(x) for x in m.groups()[:3])
    pre = m.group(4)
    ids = None
    if pre is not None:
        ids = []
        for i in pre.split("."):
            if i.isdigit():
                if not re.fullmatch(NUM, i):
                    return None
                ids.append((0, int(i), ""))
            else:
                ids.append((1, 0, i))
    return (core, ids)


def wren_cmp(a, b):
    (ca, pa), (cb, pb) = a, b
    if ca != cb:
        return _c(ca, cb)
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for x, y in zip(pa, pb):
        if x != y:
            return _c(x, y)   # numeric (0,..) older than alphanumeric (1,..); numbers as ints; strings as strings
    return _c(len(pa), len(pb))


# ---- heron
HERON = re.compile(r"\A(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?\Z" % (NUM, NUM, NUM, NUM, NUM))
SUF = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def heron_key(v):
    m = HERON.match(v)
    if not m:
        return None
    ep = int(m.group(1)) if m.group(1) else 0
    rel = [int(x) for x in m.group(2).split(".")]
    while rel and rel[-1] == 0:
        rel.pop()
    kind = m.group(3) or m.group(5)
    num = m.group(4) or m.group(6)
    return (ep, tuple(rel), SUF[kind], int(num) if num else 0)


# ---- crane
CRANE = re.compile(r"\A(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z" % NUM)


def _split(s):
    out, i = [], 0
    while i < len(s):
        j = i
        while j < len(s) and not s[j].isdigit():
            j += 1
        k = j
        while k < len(s) and s[k].isdigit():
            k += 1
        out.append((s[i:j], s[j:k]))
        i = k
    return out


def _rank(ch):
    if ch is None:
        return 1          # end of a run
    if ch == "~":
        return 0
    if ch.isalpha():
        return 2
    if ch == ".":
        return 3
    return 4              # '+'


def _nd_cmp(a, b):
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        rx, ry = _rank(x), _rank(y)
        if rx != ry:
            return _c(rx, ry)
        if rx == 2 and x != y:
            return _c(x, y)
    return 0


def _part_cmp(a, b):
    ra, rb = _split(a), _split(b)
    for i in range(max(len(ra), len(rb))):
        na, da = ra[i] if i < len(ra) else ("", "")
        nb, db = rb[i] if i < len(rb) else ("", "")
        r = _nd_cmp(na, nb)
        if r:
            return r
        r = _c(int(da or 0), int(db or 0))
        if r:
            return r
    return 0


def _digits_ok(s):
    return all(len(x) <= 9 for x in re.findall(r"[0-9]+", s))


def crane_key(v):
    m = CRANE.match(v)
    if not m:
        return None
    ep, up, rev = m.group(1), m.group(2), m.group(3)
    if not _digits_ok(up) or (rev is not None and not _digits_ok(rev)):
        return None
    return (int(ep) if ep else 0, up, rev if rev is not None else "0")


def crane_cmp(a, b):
    if a[0] != b[0]:
        return _c(a[0], b[0])
    r = _part_cmp(a[1], b[1])
    return r or _part_cmp(a[2], b[2])


def key(eco, v):
    if not isinstance(v, str) or len(v) > 64:
        return None
    return {"plain": plain_key, "wren": wren_key, "heron": heron_key, "crane": crane_key}[eco](v)


def cmp(eco, a, b):
    ka, kb = key(eco, a), key(eco, b)
    if eco == "wren":
        return wren_cmp(ka, kb)
    if eco == "crane":
        return crane_cmp(ka, kb)
    return _c(ka, kb)


def valid(eco, v):
    return key(eco, v) is not None


def older(eco, a, b):
    return cmp(eco, a, b) < 0


def same(eco, a, b):
    return cmp(eco, a, b) == 0


def inside(eco, v, ranges):
    for r in ranges:
        if (r["introduced"] is None or cmp(eco, v, r["introduced"]) >= 0) and \
           (r["fixed"] is None or cmp(eco, v, r["fixed"]) < 0):
            return True
    return False


def sort_versions(eco, vs):
    return sorted(vs, key=cmp_to_key(lambda a, b: cmp(eco, a, b)))
