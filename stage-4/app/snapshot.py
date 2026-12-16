"""Export and import of the whole service state.

An exported document carries an HMAC over its canonical content, so a document this
service did not produce (or one that was edited) is refused. The sections are also checked
against each other: the exposures must be exactly those the scans and advisories imply.

Documents of the stage-1, stage-2 and stage-3 services (formats 1 to 3: no amendments, acceptances or
revision order; formats 1 and 2: releases require nothing and
there is no history, so reads of the past start at the document's day) are accepted too, under
those services' own seals.
"""
import hashlib
import hmac
import json
import re

from . import schema
from .errors import invalid
from .model import ROLES, Blocks, State, canonical, scan_json
from .rules import fix_window, in_ranges
from .packages import sort_key, split_key

FORMAT_1 = "exposure-state-1"
FORMAT_2 = "exposure-state-2"
FORMAT_3 = "exposure-state-3"
FORMAT_4 = "exposure-state-4"
_KEYS = {FORMAT_4: b"exposure-factory/stage-4/export-integrity",
         FORMAT_1: b"exposure-factory/stage-1/export-integrity",
         FORMAT_2: b"exposure-factory/stage-2/export-integrity",
         FORMAT_3: b"exposure-factory/stage-3/export-integrity"}
_EMPTY_HISTORY = {"floor": 0, "scans": {}, "changes": {}, "closed": []}
_EMPTY_HISTORY_4 = {}
_SECTIONS = ("format", "day", "reset", "seen_tokens", "scans", "releases", "advisories",
             "exposures", "plans", "idempotency", "integrity")


def _seal(doc, format_):
    return hmac.new(_KEYS[format_], canonical(doc).encode(), hashlib.sha256).hexdigest()


# ---- export ----------------------------------------------------------------
_PLACEHOLDER = re.compile(r'"@@(\w+)@@"')


def export(state):
    """The sealed document as a list of byte chunks (their join is the JSON text)."""
    cached = state.export_cache
    if cached is not None and cached[0] == state.revision:
        return cached[1]
    steps = export_steps(state)
    try:
        while True:
            next(steps)
    except StopIteration as done:
        state.export_cache = (state.revision, done.value)
        return done.value


def export_steps(state):
    """Builds the sealed document one piece at a time: a generator that yields after each piece and
    returns the list of byte chunks (their join is the JSON text). The pieces must all be built from the
    same state: whoever pauses between them has to check that the state has not changed.

    The two largest parts, the answers kept for repeated requests and the scans of the past, are
    kept as canonical text as they happen and only joined here; the seal is hashed over the chunks as they
    are made, without joining them."""
    state.flush_facts()
    chunks, seal = [], hmac.new(_KEYS[FORMAT_4], digestmod=hashlib.sha256)

    def emit(*pieces):
        for piece in pieces:
            data = piece.encode() if isinstance(piece, str) else piece
            chunks.append(data)
            seal.update(data)

    def section(items, close=True):
        """A JSON object whose keys come sorted: items is [(key, producer)], producer() gives text or bytes
        (a producer that is a list stands for a nested object)."""
        emit("{")
        for number, (key, produce) in enumerate(sorted(items, key=lambda item: item[0])):
            emit(("," if number else "") + json.dumps(key) + ":")
            if isinstance(produce, list):      # a nested object
                yield from section(produce)
            else:
                emit(*produce())
            yield
        if close:
            emit("}")

    top = [
        ("format", lambda: [canonical(FORMAT_4)]),
        ("day", lambda: [canonical(state.day)]),
        ("reset", lambda: [canonical(_reset_section(state) if state.initialised else None)]),
        ("seen_tokens", lambda: [canonical(sorted(state.seen_tokens))]),
        ("scans", lambda: [canonical([
            {"deployment_id": d, "last_scan_day": state.deployments[d]["last_scan_day"],
             "packages": state.deployment_view(d)["packages"]} for d in state.deployment_order])]),
        ("freezes", lambda: [canonical([
            {"deployment_id": d, "from": start, "until": until}
            for d in state.deployment_order for start, until in state.deployments[d]["freezes"]])]),
        ("releases", lambda: [canonical([
            {**_package_record(package, state.release_text[(package, version)]),
             "requires": state.release_requires_text[(package, version)]}
            for package in sorted(state.releases, key=sort_key) for version in state.releases[package]])]),
        ("yanks", lambda: [canonical([
            _package_record(package, state.release_text[(package, version)])
            for package, version in sorted(state.yanked, key=lambda y: (sort_key(y[0]), y[1]))])]),
        ("advisories", lambda: [canonical([_advisory_record(state, a) for a in state.advisories.values()])]),
        ("exposures", lambda: [canonical([
            {"deployment_id": d, "advisory_id": a, "opened_day": o, "fix_by": f}
            for d, exps in sorted(state.exposures.items()) for a, (o, f) in sorted(exps.items())])]),
        ("plans", lambda: ["[" + ",".join(state.plan_json[d] for d in sorted(state.plan_json)) + "]"]),
        ("idempotency", lambda: [b"["] + state.idempotency_json.chunks() + [b"]"]),
    ]
    history = [
        ("floor", lambda: [canonical(state.history_floor)]),
        ("known_floor", lambda: [canonical(state.known_floor)]),
        ("late_floor", lambda: [canonical(state.late_floor)]),
        ("log_days", lambda: [canonical(state.log_days)]),
        ("baseline_open", lambda: [canonical(state.baseline_open)]),
        ("baseline_closed", lambda: [canonical(state.baseline_closed)]),
        ("scans", lambda: _scans_chunks(state)),
        ("changes", lambda: [canonical({d: [{"day": day, "seq": seq, "criticality": crit, "windows": windows}
                                            for day, seq, crit, windows in state.deployments[d]["change_log"]]
                                        for d in state.deployment_order})]),
        ("facts", lambda: [_facts_text(state)]),
        ("acceptances", lambda: [canonical([
            {"deployment_id": d, "advisory_id": a, "from": start, "until": until, "seq": seq}
            for (d, a), entries in sorted(state.accepts.items()) for start, until, seq in entries])]),
    ]
    top.append(("history", history))
    yield from section(top, close=False)
    seal.update(b"}")                       # the closing brace comes after the seal
    chunks.append(b',"integrity":"%s"}' % seal.hexdigest().encode())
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
        "known_floor": state.known_floor,
        "late_floor": state.late_floor,
        "log_days": state.log_days,
        "scans": "@@scans@@",
        "changes": {d: [{"day": day, "seq": seq, "criticality": crit, "windows": windows}
                        for day, seq, crit, windows in state.deployments[d]["change_log"]]
                    for d in state.deployment_order},
        "facts": "@@facts@@",
        "acceptances": [{"deployment_id": d, "advisory_id": a, "from": start, "until": until, "seq": seq}
                        for (d, a), entries in sorted(state.accepts.items()) for start, until, seq in entries],
    }


def _facts_text(state):
    """{"d001": {"A1": [[start, end, seq_from, seq_until], ...]}, ...}, each deployment's text kept
    until its facts change."""
    parts = []
    for dep_id in sorted(state.facts):
        if not state.facts[dep_id]:
            continue
        cached = state.facts_json.get(dep_id)
        if cached is None or cached[0] != state.fact_rev.get(dep_id, 0):      # (nothing, after flush_facts)
            cached = state.facts_json[dep_id] = (state.fact_rev.get(dep_id, 0), canonical(state.facts[dep_id]))
        parts.append("%s:%s" % (json.dumps(dep_id), cached[1]))
    return "{" + ",".join(parts) + "}"


def _advisory_record(state, advisory):
    return {**state.advisory_view(advisory), "exploited_seq": advisory["exploited_seq"],
            "versions": [[seq, day, texts, severity, withdrawn]
                         for seq, day, _, texts, severity, withdrawn in advisory["versions"]]}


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
    extra += ("history",) if format_ in (FORMAT_3, FORMAT_4) else ()
    schema.obj(doc, _SECTIONS + extra)
    claimed = doc["integrity"]
    if not isinstance(claimed, str):
        raise ValueError("integrity check failed")
    if format_ != FORMAT_4:
        content = {k: v for k, v in doc.items() if k != "integrity"}
        if not hmac.compare_digest(claimed, _seal(content, format_)):
            raise ValueError("integrity check failed")
    state = _build(doc, format_, extra)
    if format_ == FORMAT_4 and doc["reset"] is not None:
        # what this service would export for the state it just built must be the sealed document:
        # the seal is checked against the state, not against the formatting of the text it came in
        sealed = export(state)[-1]
        if not hmac.compare_digest(sealed[len(b',"integrity":"'):-2], claimed.encode()):
            raise ValueError("integrity check failed")
    elif format_ == FORMAT_4 and not hmac.compare_digest(_seal({k: v for k, v in doc.items() if k != "integrity"}, FORMAT_4), claimed):
        raise ValueError("integrity check failed")
    return state


def _build(doc, format_, extra):
    newer = format_ in (FORMAT_3, FORMAT_4)
    if doc["reset"] is None:
        content = _SECTIONS[3:-1] + tuple(k for k in extra if k != "history")
        if any(doc[k] for k in content) or doc["day"] != 0 or ("history" in doc and not _empty_history(doc["history"])):
            raise ValueError("an empty service has no content")
        return State()
    state = State.from_reset(doc["reset"])
    state.day = schema.day(doc["day"])
    state.seen_tokens |= set(map(schema.token, doc["seen_tokens"]))
    _load_releases(state, doc["releases"], newer)
    for item in doc.get("yanks", ()):
        eco, package, version = _package_version(item)
        if not state.is_released(package, version):
            raise ValueError("yank of an unknown release")
        state.add_yank(package, version)
    _load_advisories(state, doc["advisories"], format_ == FORMAT_4)
    _load_scans(state, doc["scans"])
    for item in doc.get("freezes", ()):
        schema.obj(item, ("deployment_id", "from", "until"))
        start = schema.day(item["from"])
        state.add_freeze(item["deployment_id"], start, schema.integer(item["until"], start, None, "until"))
    _load_exposures(state, doc["exposures"])
    state.history_floor = state.known_floor = state.late_floor = state.day
    state.log_days = [state.day]
    if format_ == FORMAT_4:
        _load_history(state, doc["history"])
    elif format_ == FORMAT_3:
        _load_old_history(state, doc["history"])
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


def _empty_history(history):
    return history in (_EMPTY_HISTORY, _EMPTY_HISTORY_4) or (
        isinstance(history, dict) and not history.get("scans") and not history.get("changes")
        and not history.get("facts") and not history.get("acceptances") and history.get("log_days") == [0]
        and history.get("floor") == 0)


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


def _load_advisories(state, items, revised):
    fields = ("advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day")
    for item in items:
        more = ("amended_day", "withdrawn_day", "exploited_seq", "versions") if revised else ()
        schema.obj(item, fields + more, ("ecosystem",) + (() if revised else ("amended_day", "withdrawn_day")))
        eco, package = schema.package_ref(item)
        keys, texts = schema.ranges(eco, item["ranges"])
        exploited = item["exploited_day"]
        advisory = {
            "advisory_id": schema.ident(item["advisory_id"]), "package": package,
            "ranges": keys, "range_text": texts, "severity": schema.integer(item["severity"], 0, 100),
            "likelihood": schema.integer(item["likelihood"], 0, 1000),
            "published_day": schema.day(item["published_day"]),
            "exploited_day": None if exploited is None else schema.day(exploited),
            "exploited_seq": 0, "amended_day": None, "withdrawn_day": None}
        advisory["versions"] = [(0, advisory["published_day"], keys, texts, advisory["severity"], False)]
        if revised:
            for field in ("amended_day", "withdrawn_day"):
                advisory[field] = None if item[field] is None else schema.day(item[field])
            advisory["exploited_seq"] = schema.integer(item["exploited_seq"], 0)
            advisory["versions"] = _versions(eco, item["versions"])
            last = advisory["versions"][-1]
            if (last[2], last[4]) != (keys, advisory["severity"]) or (last[5] != (advisory["withdrawn_day"] is not None)):
                raise ValueError("advisory versions disagree with the advisory")
        state.add_advisory(advisory)


def _versions(eco, items):
    out, last = [], (-1, 0)
    if not isinstance(items, list) or not items:
        raise ValueError("an advisory has versions")
    for entry in items:
        if not isinstance(entry, list) or len(entry) != 5:
            raise ValueError("malformed advisory version")
        seq, day, texts, severity, withdrawn = entry
        keys, texts = schema.ranges(eco, texts)
        seq, day = schema.integer(seq, 0), schema.day(day)
        if (seq, day) <= last or type(withdrawn) is not bool:
            raise ValueError("advisory versions out of order")
        last = (seq, day)
        out.append((seq, day, keys, texts, schema.integer(severity, 0, 100), withdrawn))
    return out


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
        if version is None or not state.covers(advisory, version) or opened > state.day \
                or item["fix_by"] != opened + fix_window(advisory["severity"]):
            raise ValueError("exposure disagrees with scans and advisories")
        state.exposures.setdefault(dep_id, {})[adv_id] = (opened, item["fix_by"])
    for dep_id, dep in state.deployments.items():
        for package, version in dep["packages"].items():
            for adv_id in state.advisories_by_package.get(package, ()):
                inside = state.covers(state.advisories[adv_id], version)
                if inside != (adv_id in state.exposures.get(dep_id, {})):
                    raise ValueError("exposures do not match scans and advisories")


def _open_facts(state):
    """Facts for the exposures that hold now, as of the baseline request. A document may not hold the scans
    that came before its last one (one made after an import of an older document does not), so what it says
    was open stays open from the day it says when a late scan has the history worked out again."""
    for dep_id, exposures in state.exposures.items():
        state.baseline_open[dep_id] = {adv_id: opened for adv_id, (opened, _) in exposures.items()}
        for adv_id, (opened, _) in exposures.items():
            if opened > state.day:
                raise ValueError("an exposure opened after the document's day")
            state.facts.setdefault(dep_id, {}).setdefault(adv_id, []).append([opened, None, 0, None])
            state.facts_changed(dep_id)


def _baseline_history(state):
    """A document without history: what runs now is all that is known, from its day on."""
    for dep in state.deployments.values():
        if dep["last_scan_day"] is not None:
            state.log_scan(dep, dep["last_scan_day"])
    _open_facts(state)



def _load_old_history(state, history):
    """The history of a stage-3 document: scans and changes by day (all made before the baseline
    request), and the exposures that closed."""
    schema.obj(history, ("floor", "scans", "changes", "closed"))
    state.history_floor = schema.day(history["floor"])
    _check_deployments(state, history)
    for dep_id, dep in state.deployments.items():
        dep["scan_log"], dep["scan_json"] = _scan_log(state, history["scans"][dep_id], False)
        dep["change_log"] = _change_log(history["changes"][dep_id], False)
        _check_latest(dep)
    _open_facts(state)
    for item in history["closed"]:
        schema.obj(item, ("deployment_id", "advisory_id", "opened_day", "closed_day", "fix_by"))
        opened, closed = schema.day(item["opened_day"]), schema.day(item["closed_day"])
        advisory = state.advisories[item["advisory_id"]]
        if not opened < closed <= state.day or item["fix_by"] != opened + fix_window(advisory["severity"]) \
                or item["deployment_id"] not in state.deployments:
            raise ValueError("a closed exposure is inconsistent")
        state.facts.setdefault(item["deployment_id"], {}).setdefault(item["advisory_id"], []).append(
            [opened, closed, 0, None])
        state.baseline_closed.setdefault(item["deployment_id"], []).append([item["advisory_id"], opened, closed])
        state.facts_changed(item["deployment_id"])


def _load_history(state, history):
    schema.obj(history, ("floor", "known_floor", "late_floor", "log_days", "baseline_open", "baseline_closed", "scans", "changes",
                         "facts", "acceptances"))
    if not isinstance(history["baseline_open"], dict):
        raise ValueError("baseline_open is an object")
    for dep_id, opened in history["baseline_open"].items():
        if dep_id not in state.deployments or not isinstance(opened, dict) or any(
                a not in state.advisories or type(d) is not int or d < 0 for a, d in opened.items()):
            raise ValueError("baseline_open is not valid")
        state.baseline_open[dep_id] = dict(opened)
    closed = history["baseline_closed"]
    if not isinstance(closed, dict):
        raise ValueError("baseline_closed is an object")
    for dep_id, spans in closed.items():
        if dep_id not in state.deployments or not isinstance(spans, list) or any(
                not isinstance(x, list) or len(x) != 3 or x[0] not in state.advisories
                or type(x[1]) is not int or type(x[2]) is not int or not 0 <= x[1] < x[2] for x in spans):
            raise ValueError("baseline_closed is not valid")
        state.baseline_closed[dep_id] = [list(x) for x in spans]
    state.history_floor = schema.day(history["floor"])
    state.known_floor = schema.day(history["known_floor"])
    state.late_floor = schema.day(history["late_floor"])
    log_days = history["log_days"]
    if not isinstance(log_days, list) or not log_days or any(type(d) is not int or d < 0 for d in log_days) \
            or any(a > b for a, b in zip(log_days, log_days[1:])) or log_days[-1] != state.day:
        raise ValueError("the order of requests is not valid")
    state.log_days = list(log_days)
    _check_deployments(state, history)
    for dep_id, dep in state.deployments.items():
        dep["scan_log"], dep["scan_json"] = _scan_log(state, history["scans"][dep_id], True)
        dep["change_log"] = _change_log(history["changes"][dep_id], True)
        _check_latest(dep)
    count = len(log_days)
    if not isinstance(history["facts"], dict):
        raise ValueError("facts are an object")
    for dep_id, by_advisory in history["facts"].items():
        if dep_id not in state.deployments or not isinstance(by_advisory, dict):
            raise ValueError("facts of an unknown deployment")
        for adv_id, facts in by_advisory.items():
            if adv_id not in state.advisories or not isinstance(facts, list):
                raise ValueError("facts of an unknown advisory")
            for fact in facts:
                if not isinstance(fact, list) or len(fact) != 4:
                    raise ValueError("malformed fact")
                start, end, seq_from, seq_until = fact
                if type(start) is not int or start < 0 or (end is not None and (type(end) is not int or end <= start)) \
                        or type(seq_from) is not int or not 0 <= seq_from < count \
                        or (seq_until is not None and (type(seq_until) is not int or not seq_from < seq_until < count)):
                    raise ValueError("malformed fact")
            state.facts.setdefault(dep_id, {})[adv_id] = [list(f) for f in facts]
        state.facts_changed(dep_id)
    alive = {(d, a): f for d, by in state.facts.items() for a, fs in by.items() for f in fs
             if f[3] is None and f[1] is None}
    if set(alive) != {(d, a) for d, by in state.exposures.items() for a in by} or any(
            alive[(d, a)][0] != opened for d, by in state.exposures.items() for a, (opened, _) in by.items()):
        raise ValueError("facts disagree with the exposures that hold now")
    for item in history["acceptances"]:
        schema.obj(item, ("deployment_id", "advisory_id", "from", "until", "seq"))
        if item["deployment_id"] not in state.deployments or item["advisory_id"] not in state.advisories:
            raise ValueError("an acceptance of an unknown deployment or advisory")
        start = schema.day(item["from"])
        seq = schema.integer(item["seq"], 1, count - 1, "seq")
        state.accepts.setdefault((item["deployment_id"], item["advisory_id"]), []).append(
            (start, schema.integer(item["until"], start), seq))
        state.accepted_by_dep.setdefault(item["deployment_id"], set()).add(item["advisory_id"])


def _check_deployments(state, history):
    if set(history["scans"]) != set(state.deployments) or set(history["changes"]) != set(state.deployments):
        raise ValueError("history names other deployments")


def _check_latest(dep):
    last = dep["scan_log"][-1] if dep["scan_log"] else None
    if (last[0] if last else None) != dep["last_scan_day"] or (last[2] if last else {}) != dep["packages"] \
            or (last[3] if last else {}) != dep["texts"]:
        raise ValueError("scan history disagrees with the latest scan")
    if dep["change_log"][-1][2:] != (dep["criticality"], dep["windows"]):
        raise ValueError("change history disagrees with the deployment")


def _scan_log(state, items, with_seq):
    """(sorted log by day and request, the scans as text in the order they came)."""
    log, texts_json, known, count = [], Blocks(), {}, len(state.log_days)
    for item in items:
        schema.obj(item, ("day", "packages") + (("seq",) if with_seq else ()))
        day = schema.day(item["day"])
        seq = schema.integer(item["seq"], 0, count - 1, "seq") if with_seq else 0
        packages, texts = {}, {}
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
        log.append((day, seq, packages, texts))
        texts_json.append(scan_json(day, seq, packages, texts))
    log.sort(key=lambda entry: entry[:2])
    return log, texts_json


def _change_log(items, with_seq):
    log, count = [], 0
    for item in items:
        schema.obj(item, ("day", "criticality", "windows") + (("seq",) if with_seq else ()))
        day = schema.day(item["day"])
        seq = schema.integer(item["seq"], 0) if with_seq else 0
        if log and (day, seq) < log[-1][:2]:
            raise ValueError("changes out of order")
        log.append((day, seq, schema.criticality(item["criticality"]), schema.windows(item["windows"])))
    if not log or log[0][0] != 0:
        raise ValueError("a deployment's history starts at day 0")
    return log
