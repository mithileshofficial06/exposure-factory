"""Export and import of the whole service state.

An exported document carries an HMAC over its canonical content, so a document this
service did not produce (or one that was edited) is refused. The sections are also checked
against each other: the exposures must be exactly those the scans and advisories imply.

Documents of the stage-1 and stage-2 services (formats 1 and 2: releases require nothing and
there is no history, so reads of the past start at the document's day) are accepted too, under
those services' own seals.
"""
import hashlib
import hmac
import json
import re

from . import schema
from .errors import invalid
from .model import ROLES, Blocks, State, canonical, closed_json, fix_window, in_ranges, scan_json
from .packages import sort_key, split_key

FORMAT_1 = "exposure-state-1"
FORMAT_2 = "exposure-state-2"
FORMAT_3 = "exposure-state-3"
_KEYS = {FORMAT_1: b"exposure-factory/stage-1/export-integrity",
         FORMAT_2: b"exposure-factory/stage-2/export-integrity",
         FORMAT_3: b"exposure-factory/stage-3/export-integrity"}
_EMPTY_HISTORY = {"floor": 0, "scans": {}, "changes": {}, "closed": []}
_SECTIONS = ("format", "day", "reset", "seen_tokens", "scans", "releases", "advisories",
             "exposures", "plans", "idempotency", "integrity")


def _seal(doc, format_):
    return hmac.new(_KEYS[format_], canonical(doc).encode(), hashlib.sha256).hexdigest()


# ---- export ----------------------------------------------------------------
_PLACEHOLDER = re.compile(r'"@@(\w+)@@"')


def export(state):
    """The sealed document as a list of byte chunks (their join is the JSON text).

    The two largest parts, the answers kept for repeated requests and the scans of the past, are
    kept as canonical text as they happen and only joined here; the seal is hashed over the chunks
    without joining them; and the result is kept until the next request changes the state."""
    cached = state.export_cache
    if cached is not None and cached[0] == state.revision:
        return cached[1]
    doc = {
        "format": FORMAT_3,
        "day": state.day,
        "reset": _reset_section(state) if state.initialised else None,
        "seen_tokens": sorted(state.seen_tokens),
        "scans": [{"deployment_id": d, "last_scan_day": state.deployments[d]["last_scan_day"],
                   "packages": state.deployment_view(d)["packages"]}
                  for d in state.deployment_order],
        "freezes": [{"deployment_id": d, "from": start, "until": until}
                    for d in state.deployment_order for start, until in state.deployments[d]["freezes"]],
        "releases": [{**_package_record(package, state.release_text[(package, version)]),
                      "requires": state.release_requires_text[(package, version)]}
                     for package in sorted(state.releases, key=sort_key)
                     for version in state.releases[package]],
        "yanks": [_package_record(package, state.release_text[(package, version)])
                  for package, version in sorted(state.yanked, key=lambda y: (sort_key(y[0]), y[1]))],
        "advisories": [state.advisory_view(a) for a in state.advisories.values()],
        "exposures": [{"deployment_id": d, "advisory_id": a, "opened_day": o, "fix_by": f}
                      for d, exps in sorted(state.exposures.items()) for a, (o, f) in sorted(exps.items())],
        "plans": "@@plans@@",
        "history": _history_section(state),
        "idempotency": "@@idempotency@@",
    }
    small = {
        "plans": "[" + ",".join(state.plan_json[d] for d in sorted(state.plan_json)) + "]",
        "closed": "[" + ",".join(closed_json(d, *entry) for d in state.deployment_order
                                 for entry in state.closed_exposures.get(d, ())) + "]",
    }
    big = {"idempotency": [b"["] + state.idempotency_json.chunks() + [b"]"], "scans": _scans_chunks(state)}
    parts = _PLACEHOLDER.split(canonical(doc))     # text, name, text, name, ..., text
    chunks = [parts[0].encode()]
    for name, text in zip(parts[1::2], parts[2::2]):
        chunks += big[name] if name in big else [small[name].encode()]
        chunks.append(text.encode())
    chunks[-1] = chunks[-1][:-1]                      # the closing brace comes after the seal
    seal = hmac.new(_KEYS[FORMAT_3], digestmod=hashlib.sha256)
    for chunk in chunks:
        seal.update(chunk)
    seal.update(b"}")
    chunks.append(b',"integrity":"%s"}' % seal.hexdigest().encode())
    state.export_cache = (state.revision, chunks)
    return chunks


def _scans_chunks(state):
    """{"d001":[scan, scan, ...], ...} as bytes chunks, deployments in id order."""
    chunks, separator = [], b"{"
    for dep_id in sorted(state.deployment_order):
        chunks.append(separator + json.dumps(dep_id).encode() + b":[")
        chunks += state.deployments[dep_id]["scan_json"].chunks()
        chunks.append(b"]")
        separator = b","
    chunks.append(b"}" if state.deployment_order else b"{}")
    return chunks


def _history_section(state):
    return {
        "floor": state.history_floor,
        "scans": "@@scans@@",
        "changes": {d: [{"day": day, "criticality": crit, "windows": windows}
                        for day, crit, windows in state.deployments[d]["change_log"]]
                    for d in state.deployment_order},
        "closed": "@@closed@@",
    }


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
    extra = ("freezes", "yanks") if format_ != FORMAT_1 else ()
    extra += ("history",) if format_ == FORMAT_3 else ()
    schema.obj(doc, _SECTIONS + extra)
    claimed = doc["integrity"]
    if not isinstance(claimed, str):
        raise ValueError("integrity check failed")
    if format_ != FORMAT_3:
        content = {k: v for k, v in doc.items() if k != "integrity"}
        if not hmac.compare_digest(claimed, _seal(content, format_)):
            raise ValueError("integrity check failed")
    state = _build(doc, format_, extra)
    if format_ == FORMAT_3:
        # what this service would export for the state it just built must be the sealed document:
        # the seal is checked against the state, not against the formatting of the text it came in
        sealed = export(state)[-1]
        if not hmac.compare_digest(sealed[len(b',"integrity":"'):-2], claimed.encode()):
            raise ValueError("integrity check failed")
    return state


def _build(doc, format_, extra):
    if doc["reset"] is None:
        content = _SECTIONS[3:-1] + tuple(k for k in extra if k != "history")
        if any(doc[k] for k in content) or doc["day"] != 0 or                 doc.get("history", _EMPTY_HISTORY) != _EMPTY_HISTORY:
            raise ValueError("an empty service has no content")
        return State()
    state = State.from_reset(doc["reset"])
    state.day = schema.day(doc["day"])
    state.seen_tokens |= set(map(schema.token, doc["seen_tokens"]))
    _load_releases(state, doc["releases"], format_ == FORMAT_3)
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
    state.history_floor = state.day
    if format_ == FORMAT_3:
        _load_history(state, doc["history"])
    else:
        _baseline_history(state)
    for plan in doc["plans"]:
        schema.obj(plan, ("day", "slots", "upgrades"))
        state.set_plan(schema.day(plan["day"]), plan)
    for item in doc["idempotency"]:
        schema.obj(item, ("caller", "key", "path", "body", "status", "response"))
        if not all(isinstance(item[k], str) for k in ("caller", "key", "path")) \
                or type(item["status"]) is not int:
            raise ValueError("malformed idempotency record")
        state.remember(item["caller"], item["key"], item["path"], item["body"], item["status"], item["response"])
    return state


def _package_version(item):
    schema.obj(item, ("package", "version"), ("ecosystem",))
    eco, package = schema.package_ref(item)
    return eco, package, schema.version(eco, item["version"])


def _load_releases(state, items, with_requires):
    for item in items:
        schema.obj(item, ("package", "version"), ("ecosystem", "requires") if with_requires else ("ecosystem",))
        eco, package, version = _package_version({k: v for k, v in item.items() if k != "requires"})
        needs, texts = schema.requires(eco, package, item.get("requires", []))
        state.add_release(package, version, item["version"], needs, texts)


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


def _baseline_history(state):
    """A document without history: what runs now is all that is known, from its day on."""
    for dep in state.deployments.values():
        if dep["last_scan_day"] is not None:
            state.log_scan(dep, dep["last_scan_day"])
    for dep_id, exposures in state.exposures.items():
        for adv_id, (opened, fix_by) in exposures.items():
            if opened > state.history_floor:
                raise ValueError("an exposure opened after the document's day")


def _load_history(state, history):
    schema.obj(history, ("floor", "scans", "changes", "closed"))
    state.history_floor = schema.day(history["floor"])
    if set(history["scans"]) != set(state.deployments) or set(history["changes"]) != set(state.deployments):
        raise ValueError("history names other deployments")
    for dep_id, dep in state.deployments.items():
        dep["scan_log"], dep["scan_json"] = _scan_log(state, history["scans"][dep_id])
        last = dep["scan_log"][-1] if dep["scan_log"] else None
        if (last[0] if last else None) != dep["last_scan_day"] or (last[1] if last else {}) != dep["packages"] \
                or (last[2] if last else {}) != dep["texts"]:
            raise ValueError("scan history disagrees with the latest scan")
        dep["change_log"] = _change_log(history["changes"][dep_id])
        if dep["change_log"][-1][1:] != (dep["criticality"], dep["windows"]):
            raise ValueError("change history disagrees with the deployment")
    for item in history["closed"]:
        schema.obj(item, ("deployment_id", "advisory_id", "opened_day", "closed_day", "fix_by"))
        opened, closed = schema.day(item["opened_day"]), schema.day(item["closed_day"])
        advisory = state.advisories[item["advisory_id"]]
        if not opened < closed <= state.day or item["fix_by"] != opened + fix_window(advisory["severity"]) \
                or item["deployment_id"] not in state.deployments:
            raise ValueError("a closed exposure is inconsistent")
        state.closed_exposures.setdefault(item["deployment_id"], []).append(
            (item["advisory_id"], opened, closed, item["fix_by"]))


def _scan_log(state, items):
    log, texts_json, last, known = [], Blocks(), 0, {}
    for item in items:
        schema.obj(item, ("day", "packages"))
        day = schema.day(item["day"])
        if day < last:
            raise ValueError("scans out of order")
        last, packages, texts = day, {}, {}
        for entry in item["packages"]:
            memo = None
            if type(entry) is dict and len(entry) == 3:
                memo = known.get((entry.get("ecosystem"), entry.get("package"), entry.get("version")))
            if memo is None:
                _, package, version = _package_version(entry)
                if not state.is_released(package, version):
                    raise ValueError("a past scan names an unreleased version")
                memo = (package, version)
                if len(entry) == 3 and "ecosystem" in entry:
                    known[(entry["ecosystem"], entry["package"], entry["version"])] = memo
            packages[memo[0]], texts[memo[0]] = memo[1], entry["version"]
        log.append((day, packages, texts))
        texts_json.append(scan_json(day, packages, texts))
    return log, texts_json


def _change_log(items):
    log, last = [], 0
    for item in items:
        schema.obj(item, ("day", "criticality", "windows"))
        day = schema.day(item["day"])
        if day < last:
            raise ValueError("changes out of order")
        last = day
        log.append((day, schema.criticality(item["criticality"]), schema.windows(item["windows"])))
    if not log or log[0][0] != 0:
        raise ValueError("a deployment's history starts at day 0")
    return log
