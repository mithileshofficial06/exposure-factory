"""Export and import of the whole service state.

An exported document carries an HMAC over its canonical content, so a document this
service did not produce (or one that was edited) is refused. The sections are also checked
against each other: the exposures must be exactly those the scans and advisories imply.

Documents of the stage-1 service (format 1, every package plain, no yanks or freezes) are
accepted too, under that service's own seal.
"""
import hashlib
import hmac
import json

from . import schema
from .errors import invalid
from .model import ROLES, State, fix_window, in_ranges
from .packages import sort_key, split_key

FORMAT_1 = "exposure-state-1"
FORMAT_2 = "exposure-state-2"
_KEYS = {FORMAT_1: b"exposure-factory/stage-1/export-integrity",
         FORMAT_2: b"exposure-factory/stage-2/export-integrity"}
_SECTIONS = ("format", "day", "reset", "seen_tokens", "scans", "releases", "advisories",
             "exposures", "plans", "idempotency", "integrity")


def _seal(doc, format_):
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_KEYS[format_], canonical, hashlib.sha256).hexdigest()


# ---- export ----------------------------------------------------------------
def dump(state):
    doc = {
        "format": FORMAT_2,
        "day": state.day,
        "reset": _reset_section(state) if state.initialised else None,
        "seen_tokens": sorted(state.seen_tokens),
        "scans": [{"deployment_id": d, "last_scan_day": state.deployments[d]["last_scan_day"],
                   "packages": state.deployment_view(d)["packages"]}
                  for d in state.deployment_order],
        "freezes": [{"deployment_id": d, "from": start, "until": until}
                    for d in state.deployment_order for start, until in state.deployments[d]["freezes"]],
        "releases": [_package_record(package, state.release_text[(package, version)])
                     for package in sorted(state.releases, key=sort_key)
                     for version in state.releases[package]],
        "yanks": [_package_record(package, state.release_text[(package, version)])
                  for package, version in sorted(state.yanked, key=lambda y: (sort_key(y[0]), y[1]))],
        "advisories": [state.advisory_view(a) for a in state.advisories.values()],
        "exposures": [{"deployment_id": d, "advisory_id": a, "opened_day": o, "fix_by": f}
                      for d, exps in sorted(state.exposures.items()) for a, (o, f) in sorted(exps.items())],
        "plans": [state.plans[d] for d in sorted(state.plans)],
        "idempotency": [{"caller": c, "key": k, "path": p, "body": b, "status": s, "response": r}
                        for (c, k), (p, b, s, r) in state.idempotency.items()],
    }
    doc["integrity"] = _seal(doc, FORMAT_2)
    return doc


def _package_record(package, version_text):
    ecosystem, name = split_key(package)
    return {"ecosystem": ecosystem, "package": name, "version": version_text}


def _reset_section(state):
    reset = {"teams": [{"team_id": t, "token": k} for t, k in sorted(state.team_token.items())],
             "deployments": [{k: state.deployments[d][k]
                              for k in ("deployment_id", "team_id", "criticality", "windows")}
                             for d in state.deployment_order]}
    for role in ROLES:
        reset[role + "_token"] = state.role_token[role]
    return reset


# ---- import ----------------------------------------------------------------
def load(doc):
    """Build a State from an exported document; any defect is 422."""
    try:
        return _load(doc)
    except Exception as exc:  # untrusted document: every failure is a refusal
        raise invalid("import document is not valid: %s" % exc) from exc


def _load(doc):
    if not isinstance(doc, dict) or doc.get("format") not in _KEYS:
        raise ValueError("unknown format")
    format_ = doc["format"]
    extra = ("freezes", "yanks") if format_ == FORMAT_2 else ()
    schema.obj(doc, _SECTIONS + extra)
    content = {k: v for k, v in doc.items() if k != "integrity"}
    claimed = doc["integrity"]
    if not isinstance(claimed, str) or not hmac.compare_digest(claimed, _seal(content, format_)):
        raise ValueError("integrity check failed")
    if doc["reset"] is None:
        if any(doc[k] for k in _SECTIONS[3:-1] + extra) or doc["day"] != 0:
            raise ValueError("an empty service has no content")
        return State()
    state = State.from_reset(doc["reset"])
    state.day = schema.day(doc["day"])
    state.seen_tokens |= set(map(schema.token, doc["seen_tokens"]))
    _load_releases(state, doc["releases"])
    for item in doc.get("yanks", ()):
        eco, package, version = _package_version(item)
        if not state.is_released(package, version):
            raise ValueError("yank of an unknown release")
        state.add_yank(package, version)
    _load_advisories(state, doc["advisories"])
    _load_scans(state, doc["scans"])
    for item in doc.get("freezes", ()):
        schema.obj(item, ("deployment_id", "from", "until"))
        start = schema.day(item["from"])
        state.add_freeze(item["deployment_id"], start, schema.integer(item["until"], start, None, "until"))
    _load_exposures(state, doc["exposures"])
    for plan in doc["plans"]:
        schema.obj(plan, ("day", "slots", "upgrades"))
        state.plans[schema.day(plan["day"])] = plan
    for item in doc["idempotency"]:
        schema.obj(item, ("caller", "key", "path", "body", "status", "response"))
        if not all(isinstance(item[k], str) for k in ("caller", "key", "path")) \
                or type(item["status"]) is not int:
            raise ValueError("malformed idempotency record")
        state.idempotency[(item["caller"], item["key"])] = (
            item["path"], item["body"], item["status"], item["response"])
    return state


def _package_version(item):
    schema.obj(item, ("package", "version"), ("ecosystem",))
    eco, package = schema.package_ref(item)
    return eco, package, schema.version(eco, item["version"])


def _load_releases(state, items):
    for item in items:
        _, package, version = _package_version(item)
        state.add_release(package, version, item["version"])


def _load_advisories(state, items):
    for item in items:
        schema.obj(item, ("advisory_id", "package", "ranges", "severity", "likelihood",
                          "published_day", "exploited_day"), ("ecosystem",))
        eco, package = schema.package_ref(item)
        keys, texts = schema.ranges(eco, item["ranges"])
        exploited = item["exploited_day"]
        state.add_advisory({
            "advisory_id": schema.ident(item["advisory_id"]), "package": package,
            "ranges": keys, "range_text": texts, "severity": schema.integer(item["severity"], 0, 100),
            "likelihood": schema.integer(item["likelihood"], 0, 1000),
            "published_day": schema.day(item["published_day"]),
            "exploited_day": None if exploited is None else schema.day(exploited)})


def _load_scans(state, items):
    for item in items:
        schema.obj(item, ("deployment_id", "last_scan_day", "packages"))
        dep = state.deployments[item["deployment_id"]]
        dep["last_scan_day"] = None if item["last_scan_day"] is None else schema.day(item["last_scan_day"])
        for entry in item["packages"]:
            _, package, version = _package_version(entry)
            if not state.is_released(package, version) or package in dep["packages"]:
                raise ValueError("scan names an unreleased or repeated package")
            dep["packages"][package] = version
            dep["texts"][package] = entry["version"]


def _load_exposures(state, items):
    for item in items:
        schema.obj(item, ("deployment_id", "advisory_id", "opened_day", "fix_by"))
        dep_id, adv_id = item["deployment_id"], item["advisory_id"]
        advisory = state.advisories[adv_id]
        version = state.deployments[dep_id]["packages"].get(advisory["package"])
        opened = schema.day(item["opened_day"])
        if version is None or not in_ranges(version, advisory["ranges"]) or opened > state.day \
                or item["fix_by"] != opened + fix_window(advisory["severity"]):
            raise ValueError("exposure disagrees with scans and advisories")
        state.exposures.setdefault(dep_id, {})[adv_id] = (opened, item["fix_by"])
    for dep_id, dep in state.deployments.items():
        for package, version in dep["packages"].items():
            for adv_id in state.advisories_by_package.get(package, ()):
                inside = in_ranges(version, state.advisories[adv_id]["ranges"])
                if inside != (adv_id in state.exposures.get(dep_id, {})):
                    raise ValueError("exposures do not match scans and advisories")
