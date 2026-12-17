import pytest
from conftest import CFG, T1, T2, FEED, SCAN, OPS
from helpers2 import *
import vers

BAD_ECO = ["Plain", "npm", "", "WREN", "plain ", 5, True, ["plain"], {}]


# ------------------------------------------------------------ ecosystems

def test_default_and_explicit_ecosystem_on_release(env):
    """Without it, the package is in plain. Any other value is 422 validation_failed. Every record that names a package carries its ecosystem."""
    j = expect(rel(None, "libz", "1.0.0"), 201)
    assert j == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}
    for e in ECOS:
        j = expect(rel(e, "q", "2.0.0"), 201)
        assert j == {"release": {"ecosystem": e, "package": "q", "version": "2.0.0", "day": 0}}
    expect(rel("plain", "libz", "1.0.0"), 409, "already_released")   # default is plain
    expect(rel(None, "q", "2.0.0"), 409, "already_released")
    for e in ECOS:
        expect(rel(e, "q", "2.0.0"), 409, "already_released")
    for bad in BAD_ECO:
        expect(rel(bad, "zz", "1.0.0"), 422, "validation_failed")
    expect(rel("heron", "zz", "1.0.0"), 201)        # nothing was recorded by the refused ones


def test_ecosystem_is_part_of_the_package(env):
    """A package is its ecosystem and its name together: libz in wren and libz in crane are two packages, each with its own releases and advisories."""
    expect(rel("wren", "libz", "1.0.0"), 201)
    expect(rel("crane", "libz", "1.0.0"), 201)
    expect(adv("A1", "wren", "libz", [rng(None, None)], 50, 5), 201)
    expect(scn("d1", [("crane", "libz", "1.0.0")], 1), 200)
    assert all_expos() == []
    expect(scn("d1", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0.0")], 2), 200)   # a deployment may run both
    es = all_expos()
    assert len(es) == 1 and es[0]["ecosystem"] == "wren" and es[0]["package"] == "libz"
    # unreleased in that ecosystem
    expect(scn("d2", [("heron", "libz", "1.0.0")], 3), 409, "unknown_release")
    expect(scn("d2", [(None, "libz", "1.0.0")], 3), 409, "unknown_release")
    expect(adv("A2", "crane", "libz", [rng(None, None)], 50, 5, 4), 201)
    assert keyset(all_expos()) == [("d1", "A1"), ("d1", "A2")]
    # a package may be listed once per ecosystem, not twice in one
    expect(scn("d2", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 5), 422, "validation_failed")
    expect(scn("d2", [("wren", "libz", "1.0.0"), (None, "libz", "1.0.0")], 5), 409, "unknown_release")
    expect(rel("plain", "libz", "1.0.0", 5), 201)
    expect(scn("d2", [("wren", "libz", "1.0.0"), (None, "libz", "1.0.0")], 6), 200)
    expect(scn("d2", [("plain", "libz", "1.0.0"), (None, "libz", "1.0.0")], 6), 422, "validation_failed")
    for bad in BAD_ECO:
        expect(scn("d2", [(bad, "libz", "1.0.0")], 7), 422, "validation_failed")
        expect(adv("A9", bad, "libz", [rng()], 1, 1, 7), 422, "validation_failed")


def test_records_carry_ecosystem(env):
    """Every record that names a package carries its ecosystem beside it (release, advisory, deployment packages, exposure, plan upgrades)."""
    d = Day()
    for e in ECOS:
        expect(rel(e, "libz", "1.0.0", d()), 201)
        expect(rel(e, "libz", "2.0.0", d()), 201)
    ra = [rng("1.0.0", "2.0.0")]
    j = expect(adv("A1", "heron", "libz", ra, 75, 120, d()), 201)
    assert j == {"advisory": {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": ra, "severity": 75,
                              "likelihood": 120, "published_day": d.d, "exploited_day": None}}
    j = expect(adv("A0", None, "libz", ra, 75, 120, d()), 201)
    assert j["advisory"]["ecosystem"] == "plain"
    g = expect(rawcall("GET", "/advisories/A1", OPS), 200)
    assert g["advisory"]["ecosystem"] == "heron"
    j = expect(rawcall("POST", "/advisories/A1/exploited", FEED, {"day": d()}), 200)
    assert j["advisory"]["ecosystem"] == "heron" and j["advisory"]["exploited_day"] == d.d
    s = expect(scn("d3", [("heron", "libz", "1.0.0"), (None, "libz", "1.0.0")], d()), 200)
    assert s["deployment"]["packages"] == [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                                           {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    es = all_expos()
    assert sorted((e["advisory_id"], e["ecosystem"], e["package"], e["version"]) for e in es) == \
        [("A0", "plain", "libz", "1.0.0"), ("A1", "heron", "libz", "1.0.0")]
    for e in es:
        assert set(e) == {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue"}
    p = expect(plan2(d(), 10), 201)["plan"]
    assert p["upgrades"], p
    for u in p["upgrades"]:
        assert set(u) == {"deployment_id", "ecosystem", "package", "version"} and u["ecosystem"] in ("plain", "heron")
    assert {u["ecosystem"] for u in p["upgrades"]} == {"plain", "heron"}


def test_package_order_by_ecosystem_then_name(env):
    """A deployment's packages are in order of ecosystem name, then package name, each compared as a string."""
    items = [("crane", "a"), ("heron", "z"), ("plain", "b"), ("wren", "a"), ("heron", "a"), ("plain", "a-b"), ("plain", "a1"),
             ("crane", "0x"), ("wren", "ab"), ("heron", "a-")]
    for e, p in items:
        expect(rel(e, p, "1.0.0"), 201)
    expect(scn("d1", [(e, p, "1.0.0") for e, p in items], 1), 200)
    want = [{"ecosystem": e, "package": p, "version": "1.0.0"} for e, p in sorted(items)]
    assert dep2("d1")["packages"] == want
    assert dep2("d1", T1)["packages"] == want
    j = expect(rawcall("GET", "/deployments/d1", T1), 200)
    assert j["deployment"]["packages"] == want


def test_exposures_ecosystem_filter(env):
    """GET /exposures takes one more optional query parameter, ecosystem: only the exposures of packages in that ecosystem. Any other value is 422."""
    d = Day()
    for e in ECOS:
        expect(rel(e, "lib", "1.0.0", d()), 201)
        expect(adv("A-" + e, e, "lib", [rng(None, None)], 10, 1, d()), 201)
        expect(adv("B-" + e, e, "lib", [rng(None, None)], 10, 1, d()), 201)
    expect(scn("d1", [(e, "lib", "1.0.0") for e in ECOS], d()), 200)
    expect(scn("d3", [("wren", "lib", "1.0.0"), ("crane", "lib", "1.0.0")], d()), 200)
    assert len(all_expos()) == 12
    for e in ECOS:
        es = all_expos(ecosystem=e)
        want = 4 if e in ("wren", "crane") else 2
        assert len(es) == want and all(x["ecosystem"] == e for x in es), e
        assert [x["advisory_id"] for x in es if x["deployment_id"] == "d1"] == ["A-" + e, "B-" + e]
    j = expect(expos(ecosystem="wren", deployment_id="d3", limit=1), 200)
    assert len(j["exposures"]) == 1 and j["has_more"] is True and j["exposures"][0]["advisory_id"] == "A-wren"
    j = expect(expos(ecosystem="wren", deployment_id="d3", limit=1, after="d3/A-wren"), 200)
    assert [x["advisory_id"] for x in j["exposures"]] == ["B-wren"] and j["has_more"] is False
    j = expect(expos(T1, ecosystem="crane"), 200)
    assert {x["deployment_id"] for x in j["exposures"]} == {"d1"}
    for bad in ("Plain", "npm", "plain,wren", "WREN", "%20"):
        expect(expos(ecosystem=bad), 422, "validation_failed")
        expect(expos(T1, ecosystem=bad), 422, "validation_failed")
    # pagination of the unfiltered list still crosses ecosystems in id order
    got = [(x["deployment_id"], x["advisory_id"]) for x in all_expos()]
    assert got == sorted(got)


# ------------------------------------------------------------ versions

VALID = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0", "1.0.0-0", "1.0.0-alpha-1", "1.0.0-x.7.z.92",
             "1.0.0-0A.is.legal", "1.0.0+001", "1.0.0-a+b", "1.0.0--", "1.0.0-123456789", "1.0.0+-.-"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "0", "1.2.3.4.5", "2.0a1", "2.0b0",
              "0!1.0", "999999999!1", "1.0.dev999999999", "10.20", "1.0a0"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1", "1.0-0", "1.2.3a", "9.9.9-1.2", "1.01", "1.0~", "1~~",
              "0:1.0", "1.0-a", "1.0-~", "1+", "1.0.", "3a", "007", "1.0-007", "1a2b3c", "999999999:1", "1.999999999"],
}
INVALID = {
    "plain": ["1.0", "01.0.0", "1.2.3-rc1", "1.2.3.4", "", " 1.0.0", "1.0.0 ", "1000000000.0.0", "-1.0.0", "1.0.0+x", "v1.0.0", "1.0.0\n"],
    "wren": ["1.0", "01.0.0", "1.0.0-", "1.0.0-01", "1.0.0-rc..1", "1.0.0+", "1.0.0-rc_1", "1.0.0-rc.1+", "v1.0.0", "1.0.0-1234567890",
             "1.0.0+a..b", "1.0.0-.a", "1.0.0-a.", "1.0.0 ", "1.0.0-rc.00", "1.0.0-rc 1", "1.0.0+a_b", "1.0.0-é", "1.0.0.0", "1.0.0-a+b+c", "1.0.00",
             "1.0.0-a-+", "1000000000.0.0", ""],
    "heron": ["1.2.3.4.5.6", "01.0", "1.0rc", "1.0.rc1", "1.0post1", "1.0.a1", "1.0a1.post1", "!1.0", "1!", "1.0-1", "v1.0", "1.0.dev", "1.0.dev01",
              "1.0.post01", "1.0rc1+local", "01!1.0", "1..0", "", "1.0.", ".1", "1.0c1", "1.0.alpha1", "1.0a01", "1000000000!1", "1.0.0.0.0.0", "1!2!3",
              "1.0 ", "1.0a", "1.0dev1", "1.0.POST1", "1.0RC1"],
    "crane": ["", "a1", "1.2-", "1.2:3", ":1.2", "1:", "1_2", "1.2 3", "1.2-3-4", "01:1.0", "1234567890:1", "1.1234567890", "1.0-1234567890", "-1", "1.0-",
              "1:2:3", "1.0~-", "1.0\n", "é1", "1.0-é", "1.0,1", "1.0/1", ":", "1.0-~-", "x"],
}


@pytest.mark.parametrize("eco", ECOS)
def test_version_grammar_in_release(env, eco):
    """Text that is not a version of the package's ecosystem is 422 validation_failed. (Each ecosystem's version text.)"""
    d = Day()
    done = []
    for v in VALID[eco]:
        assert vers.valid(eco, v), v
        if any(vers.same(eco, v, w) for w in done):
            expect(rel(eco, "g", v, d()), 409, "already_released")
        else:
            j = expect(rel(eco, "g", v, d()), 201)
            assert j["release"]["version"] == v
            done.append(v)
    for v in INVALID[eco]:
        assert not vers.valid(eco, v), v
        expect(rel(eco, "bad", v, d()), 422, "validation_failed")
    for v in (1, None, 1.0, True, ["1.0.0"], {}):
        expect(rel(eco, "bad", v, d()), 422, "validation_failed")
    # no refused one was recorded
    expect(scn("d1", [(eco, "bad", "1.0.0")], d()), 409, "unknown_release")


@pytest.mark.parametrize("eco", ECOS)
def test_version_grammar_in_scan_and_ranges(env, eco):
    """A range's bounds are in its advisory's ecosystem; a scan's versions are in the entry's ecosystem."""
    d = Day()
    expect(rel(eco, "g", "1.0.0", d()), 201)
    for v in INVALID[eco][:12]:
        expect(scn("d1", [(eco, "g", v)], d()), 422, "validation_failed")
        expect(adv("X", eco, "g", [rng(v, None)], 1, 1, d()), 422, "validation_failed")
        expect(adv("X", eco, "g", [rng(None, v)], 1, 1, d()), 422, "validation_failed")
    for n, v in enumerate(VALID[eco][:6]):
        ok = adv("V%d" % n, eco, "g", [rng(v, None)], 1, 1, d())
        assert ok[0] == 201, (v, ok)
    assert d.d >= 0
    expect(rawcall("GET", "/advisories/X", OPS), 404, "not_found")


def test_version_syntax_depends_on_ecosystem(env):
    """Each ecosystem has its own version text: the same text is valid in one and not in another."""
    cases = [("plain", "1.4.0-rc.2"), ("wren", "1.4"), ("plain", "2.0"), ("heron", "1.0.0-rc.1"), ("wren", "2.0rc1"), ("heron", "1.0~rc1"),
             ("crane", "1.0-rc.1-1"), ("plain", "1:1.0.0"), ("wren", "1!1.0.0")]
    for eco, v in cases:
        expect(rel(eco, "z", v), 422, "validation_failed")
    for eco, v in (("wren", "1.4.0-rc.2"), ("heron", "2.0"), ("crane", "1.4"), ("heron", "1!1.0"), ("crane", "1:1.0"), ("crane", "1.0~rc1"), ("heron", "2.0rc1")):
        expect(rel(eco, "z", v), 201)


def test_version_length_limit(env):
    """Text ... longer than 64 characters is 422 validation_failed."""
    ok = {"crane": "1" + "a" * 63, "wren": "1.0.0-" + "a" * 58}
    for e in ("crane", "wren"):
        assert len(ok[e]) == 64
        expect(rel(e, "len", ok[e]), 201)
        too = ok[e] + "a"
        assert len(too) == 65
        expect(rel(e, "len", too), 422, "validation_failed")
        expect(scn("d1", [(e, "len", too)], 1), 422, "validation_failed")
        expect(adv("L", e, "len", [rng(too, None)], 1, 1, 1), 422, "validation_failed")
    # leading zeros do not buy extra characters: 9-digit limit on epochs, crane digit runs and heron numbers
    expect(rel("heron", "len", "0" * 40 + "1"), 422, "validation_failed")
    expect(rel("crane", "len", "1." + "0" * 70), 422, "validation_failed")


# ---------------------------------------------------------------- ordering

ORDER = {
    "plain": [["0.9.9"], ["1.0.0"], ["1.2.0"], ["1.9.0"], ["1.10.0"], ["2.0.0"], ["10.0.0"]],
    "wren": [["1.0.0-A"], ["1.0.0-B"], ["1.0.0-a"], ["1.0.0-alpha"], ["1.0.0-alpha.beta"], ["1.0.0-alpha.1"], ["1.0.0-beta"], ["1.0.0-beta.2"],
             ["1.0.0-beta.11"], ["1.0.0-rc.1"], ["1.0.0-0"], ["1.0.0-1"], ["1.0.0-2"], ["1.0.0-10"], ["1.0.0", "1.0.0+b1", "1.0.0+z.9"],
             ["1.0.1-0"], ["1.0.1"], ["1.1.0"], ["1.10.0"], ["2.0.0-rc.1+exp"], ["2.0.0"]],
    "heron": [["0.9"], ["1.0.dev1"], ["1.0.dev2"], ["1.0.dev10"], ["1.0a1"], ["1.0a2"], ["1.0b1"], ["1.0rc1"], ["1.0rc2"], ["1.0", "1.0.0", "1.0.0.0", "0!1.0"],
              ["1.0.post1", "1.0.0.post1"], ["1.0.post2"], ["1.0.1.dev1"], ["1.0.1"], ["1.1"], ["1.9"], ["1.10"], ["2.0.dev0"], ["2"], ["1!0.1"], ["1!1"], ["2!0"]],
    "crane": [["0.9"], ["1.0~~"], ["1.0~"], ["1.0~rc1"], ["1.0~rc2"], ["1.0", "1.0-0", "0:1.0", "1.00", "1.0-00"], ["1.0-1"], ["1.0-2"], ["1.0-10"],
              ["1.0a"], ["1.0b"], ["1.0."], ["1.0+"], ["1.0+dfsg"], ["1.1", "1.01"], ["1.2"], ["1.9"], ["1.10"], ["2"], ["1:0.1"], ["1:1.0"], ["2:0"]],
}


@pytest.mark.parametrize("eco", ECOS)
def test_version_order(env, eco):
    """Each ecosystem has its own order: versions compare by its rules; the same version is neither older than the other."""
    groups = ORDER[eco]
    # sanity: my reference agrees with itself on the claimed order
    for i, g in enumerate(groups):
        for v in g:
            assert vers.valid(eco, v), v
            for j, h in enumerate(groups):
                for w in h:
                    c = vers.cmp(eco, v, w)
                    assert (c < 0) == (i < j) and (c == 0) == (i == j), (v, w)
    order_check(eco, groups, "ord", Day())


def test_crane_digit_runs_and_wren_numeric_ids(env):
    """Two digit runs compare as numbers; an empty run is 0. a numeric identifier is newer than an alphanumeric one."""
    d = Day()
    order_check("crane", [["1.0a"], ["1.0a1"], ["1.0a2"], ["1.0a10"], ["1.0.1"], ["1.0.2"], ["1.0.10"], ["1.0.100"], ["1.1"], ["1.10"]], "dr", d)
    order_check("wren", [["1.0.0-a"], ["1.0.0-1.a"], ["1.0.0-1.a.0"], ["1.0.0-1.b"], ["1.0.0-1.9"], ["1.0.0-1.10"], ["1.0.0-2"], ["1.0.0-9"], ["1.0.0-10"]], "ni", d)


# ------------------------------------------------------- same version semantics

SAME = {"plain": None, "wren": ("1.0.0", "1.0.0+build.5"), "heron": ("1.0", "1.0.0"), "crane": ("1.0", "1.0-0")}


@pytest.mark.parametrize("eco", ["wren", "heron", "crane"])
def test_same_version_rules(env, eco):
    """Every rule about a released version means the same version, not the same text: already_released, unknown_release; records keep the text as written."""
    a, b = SAME[eco]
    d = Day()
    assert expect(rel(eco, "s", a, d()), 201)["release"]["version"] == a
    expect(rel(eco, "s", b, d()), 409, "already_released")
    expect(rel(eco, "s", a, d()), 409, "already_released")
    # a scan naming the other spelling is a released version, and is kept as written
    j = expect(scn("d1", [(eco, "s", b)], d()), 200)
    assert j["deployment"]["packages"] == [{"ecosystem": eco, "package": "s", "version": b}]
    assert dep2("d1")["packages"][0]["version"] == b
    # ranges are kept as published, and equal bounds are not older than each other
    expect(adv("R0", eco, "s", [rng(a, b)], 10, 1, d()), 422, "validation_failed")
    expect(adv("R0", eco, "s", [rng(b, a)], 10, 1, d()), 422, "validation_failed")
    r = [rng(b, None)]
    assert expect(adv("R1", eco, "s", r, 10, 1, d()), 201)["advisory"]["ranges"] == r
    assert expect(rawcall("GET", "/advisories/R1", OPS), 200)["advisory"]["ranges"] == r
    es = all_expos()
    assert len(es) == 1 and es[0]["version"] == b
    first_open = es[0]["opened_day"]
    # a later scan of the other spelling: same exposure (still open), version as written by the latest scan
    expect(scn("d1", [(eco, "s", a)], d()), 200)
    es = all_expos()
    assert len(es) == 1 and es[0]["version"] == a and es[0]["opened_day"] == first_open
    assert dep2("d1")["packages"][0]["version"] == a
    # unreleased is judged by same-version too
    expect(scn("d1", [(eco, "s", "7.7")], d()) if eco != "wren" else scn("d1", [(eco, "s", "7.7.7")], d()), 409, "unknown_release")


def test_range_inside_uses_equivalence_and_plan_text(env):
    """A version v is inside a range ... using this order; an upgrade as the plan wrote it (the release as released)."""
    d = Day()
    for v in ("1.0", "2.0.0", "3"):
        expect(rel("heron", "h", v, d()), 201)
    expect(adv("A", "heron", "h", [rng(None, "2.0")], 50, 1, d()), 201)   # fixed 2.0 == released 2.0.0
    expect(scn("d3", [("heron", "h", "1.0.0")], d()), 200)
    assert len(all_expos()) == 1
    p = expect(plan2(d(), 5), 201)["plan"]
    assert p["upgrades"] and all(u["ecosystem"] == "heron" and u["package"] == "h" for u in p["upgrades"])
    assert p["upgrades"][0]["version"] in ("2.0.0", "3")             # the release as released, never "2.0" or "3.0"
    expect(scn("d3", [("heron", "h", "2.0")], d()), 200)               # not inside [..., 2.0)
    assert all_expos() == []
    # crane: fixed bound with a zero revision
    expect(rel("crane", "c", "1.0", d()), 201)
    expect(rel("crane", "c", "1.1-1", d()), 201)
    expect(adv("B", "crane", "c", [rng("1.0-0", "1.1")], 50, 1, d()), 201)
    expect(scn("d3", [("crane", "c", "1.0")], d()), 200)
    assert [e["advisory_id"] for e in all_expos()] == ["B"]
    expect(scn("d3", [("crane", "c", "1.1-1")], d()), 200)
    assert all_expos() == []


def test_wren_build_metadata_ignored_everywhere(env):
    """4. Build metadata is ignored."""
    d = Day()
    expect(rel("wren", "w", "1.0.0-rc.1+a", d()), 201)
    expect(rel("wren", "w", "1.0.0-rc.1+b", d()), 409, "already_released")
    expect(rel("wren", "w", "1.0.0", d()), 201)
    expect(adv("A", "wren", "w", [rng("1.0.0-rc.1+zzz", "1.0.0+yyy")], 50, 1, d()), 201)
    expect(scn("d3", [("wren", "w", "1.0.0-rc.1+b")], d()), 200)
    assert len(all_expos()) == 1
    expect(scn("d3", [("wren", "w", "1.0.0+q")], d()), 200)
    assert all_expos() == []


def test_unreleased_and_released_text_checks(env):
    """A package and version that have not been released is 409 unknown_release (per ecosystem, per version)."""
    expect(rel("heron", "u", "1.0", 0), 201)
    expect(scn("d1", [("heron", "u", "1.1")], 1), 409, "unknown_release")
    expect(scn("d1", [("crane", "u", "1.0")], 1), 409, "unknown_release")
    expect(scn("d1", [("heron", "u", "1.0.0")], 1), 200)
    expect(scn("d1", [("heron", "u", "1.0a1")], 2), 409, "unknown_release")
