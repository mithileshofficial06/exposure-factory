"""Export and import of the whole service state.

An exported document carries an HMAC over its canonical content, so a document
this service did not produce (or one that was edited) is refused. The sections
are also checked against each other: the exposures must be exactly those that
the scans and advisories imply.
"""
import hashlib
import hmac
import json

from . import schema
from .errors import invalid
from .model import ROLES, State, fix_window, in_ranges

FORMAT = "exposure-state-1"
_KEY = b"exposure-factory/stage-1/export-integrity"


def _seal(doc):
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_KEY, canonical, hashlib.sha256).hexdigest()


def dump(state):
    doc = _content(state)
    doc["integrity"] = _seal(doc)
    return doc


def _content(state):
    if not state.initialised:
        reset = None
    else:
        reset = _reset_section(state)
    return _sections(state, reset)


def _reset_section(state):
    teams = [{"team_id": t, "token": k} for t, k in sorted(state.team_token.items())]
    deployments = [{k: state.deployments[d][k] for k in ("deployment_id", "team_id", "criticality", "windows")}
                   for d in state.deployment_order]
    reset = {"teams": teams, "deployments": deployments}
    for role in ROLES:
        reset[role + "_token"] = state.role_token[role]
    return reset


def _sections(state, reset):
    return {
        "format": FORMAT,
        "day": state.day,
        "reset": reset,
        "seen_tokens": sorted(state.seen_tokens),
        "scans": [{"deployment_id": d, "last_scan_day": state.deployments[d]["last_scan_day"],
                   "packages": state.deployment_view(d)["packages"]}
                  for d in state.deployment_order],
        "releases": [{"package": p, "version": schema.format_version(v)}
                     for p, vs in sorted(state.releases.items()) for v in vs],
        "advisories": [state.advisory_view(a) for a in state.advisories.values()],
        "exposures": [{"deployment_id": d, "advisory_id": a, "opened_day": o, "fix_by": f}
                      for d, exps in sorted(state.exposures.items()) for a, (o, f) in sorted(exps.items())],
        "plans": [state.plans[d] for d in sorted(state.plans)],
        "idempotency": [{"caller": c, "key": k, "path": p, "body": b, "status": s, "response": r}
                        for (c, k), (p, b, s, r) in state.idempotency.items()],
    }


def load(doc):
    """Build a State from an exported document; any defect is 422."""
    try:
        return _load(doc)
    except Exception as exc:  # untrusted document: every failure is a refusal
        raise invalid("import document is not valid: %s" % exc) from exc


def _load(doc):
    schema.obj(doc, ("format", "day", "reset", "seen_tokens", "scans", "releases",
                     "advisories", "exposures", "plans", "idempotency", "integrity"))
    claimed = doc["integrity"]
    content = {k: v for k, v in doc.items() if k != "integrity"}
    if not isinstance(claimed, str) or not hmac.compare_digest(claimed, _seal(content)):
        raise ValueError("integrity check failed")
    if doc["format"] != FORMAT:
        raise ValueError("unknown format")
    if doc["reset"] is None:
        if any(doc[k] for k in ("seen_tokens", "scans", "releases", "advisories", "exposures",
                                "plans", "idempotency")) or doc["day"] != 0:
            raise ValueError("an empty service has no content")
        return State()
    state = State.from_reset(doc["reset"])
    state.day = schema.day(doc["day"])
    state.seen_tokens |= set(map(schema.token, doc["seen_tokens"]))
    for item in doc["releases"]:
        schema.obj(item, ("package", "version"))
        state.add_release(schema.package_name(item["package"]), schema.version(item["version"]))
    for item in doc["advisories"]:
        schema.obj(item, ("advisory_id", "package", "ranges", "severity", "likelihood",
                          "published_day", "exploited_day"))
        exploited = item["exploited_day"]
        state.add_advisory({
            "advisory_id": schema.ident(item["advisory_id"]), "package": schema.package_name(item["package"]),
            "ranges": schema.ranges(item["ranges"]), "severity": schema.integer(item["severity"], 0, 100),
            "likelihood": schema.integer(item["likelihood"], 0, 1000),
            "published_day": schema.day(item["published_day"]),
            "exploited_day": None if exploited is None else schema.day(exploited)})
    for item in doc["scans"]:
        schema.obj(item, ("deployment_id", "last_scan_day", "packages"))
        dep = state.deployments[item["deployment_id"]]
        dep["last_scan_day"] = None if item["last_scan_day"] is None else schema.day(item["last_scan_day"])
        for entry in item["packages"]:
            schema.obj(entry, ("package", "version"))
            package, version = schema.package_name(entry["package"]), schema.version(entry["version"])
            if not state.is_released(package, version) or package in dep["packages"]:
                raise ValueError("scan names an unreleased or repeated package")
            dep["packages"][package] = version
    for item in doc["exposures"]:
        schema.obj(item, ("deployment_id", "advisory_id", "opened_day", "fix_by"))
        dep_id, adv_id = item["deployment_id"], item["advisory_id"]
        advisory = state.advisories[adv_id]
        version = state.deployments[dep_id]["packages"].get(advisory["package"])
        opened = schema.day(item["opened_day"])
        if version is None or not in_ranges(version, advisory["ranges"]) or opened > state.day \
                or item["fix_by"] != opened + fix_window(advisory["severity"]):
            raise ValueError("exposure disagrees with scans and advisories")
        state.exposures.setdefault(dep_id, {})[adv_id] = (opened, item["fix_by"])
    _require_all_exposures(state)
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


def _require_all_exposures(state):
    for dep_id, dep in state.deployments.items():
        for package, version in dep["packages"].items():
            for adv_id in state.advisories_by_package.get(package, ()):
                inside = in_ranges(version, state.advisories[adv_id]["ranges"])
                if inside != (adv_id in state.exposures.get(dep_id, {})):
                    raise ValueError("exposures do not match scans and advisories")
