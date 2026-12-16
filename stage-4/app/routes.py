"""The API operations. Reads and writes are plain functions of (state, ...)."""
import re
from bisect import bisect_left

from . import schema
from .errors import conflict, invalid, not_found
from .model import caller_kind
from .packages import split_key


class Route:
    def __init__(self, name, method, pattern, roles, *, resolve=None, validate=None,
                 apply=None, read=None, restore=None, late=False):
        self.name, self.method, self.roles, self.late = name, method, roles, late
        self.pattern = re.compile(pattern)
        self.resolve, self.validate = resolve, validate
        self.contextual = validate is _amend_validate
        self.apply, self.read, self.restore = apply, read, restore

    def parse(self, body, state, params):
        """The validated request: validators of requests that depend on the state get it as well."""
        return self.validate(body, state, params) if self.contextual else self.validate(body)

    @property
    def mutates(self):
        return self.apply is not None


def _deployment_of(state, caller, params):
    dep = state.deployments.get(params["deployment_id"])
    if dep is None or (caller_kind(caller) == "team" and caller != "team:" + dep["team_id"]):
        raise not_found("unknown deployment")


def _advisory_exists(state, caller, params):
    if params["advisory_id"] not in state.advisories:
        raise not_found("unknown advisory")


# ---- tokens -------------------------------------------------------------
def _tokens_validate(body):
    schema.obj(body, ("token", "day"), ("team_id", "role", "feed", "scanner"))
    selectors = [key for key in ("role", "feed", "scanner") if key in body]
    if len(selectors) > 1:
        raise invalid("name at most one of role, feed, scanner")
    target = "team"
    if selectors:
        if selectors[0] == "role":
            target = body["role"]
            if target not in ("team", "feed", "scanner"):
                raise invalid("role must be team, feed or scanner")
        elif body[selectors[0]] is True:
            target = selectors[0]
        else:
            raise invalid("%s must be true" % selectors[0])
    team_id = schema.ident(body["team_id"], "team_id") if "team_id" in body else None
    if team_id is None and target == "team":
        raise invalid("a team token needs team_id")
    return {"day": schema.day(body["day"]), "team_id": team_id,
            "token": schema.token(body["token"]), "target": target}


def _tokens_apply(state, params, req, caller):
    if req["team_id"] is not None and req["team_id"] not in state.team_token:
        raise not_found("unknown team")
    if req["token"] in state.seen_tokens:
        raise conflict("token_taken", "token is or was held")
    caller = "team:" + req["team_id"] if req["target"] == "team" else req["target"]
    state.replace_token(caller, req["token"])
    return 200, {"token": {"team_id": req["team_id"], "day": req["day"]}}


# ---- releases, yanks and advisories ----------------------------------------
def _release_ref(body):
    eco, package = schema.package_ref(body)
    return {"package": package, "ecosystem": eco, "version": schema.version(eco, body["version"]),
            "text": body["version"], "day": schema.day(body["day"])}


def _releases_validate(body):
    schema.obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
    req = _release_ref(body)
    req["needs"], req["needs_text"] = schema.requires(req["ecosystem"], req["package"], body.get("requires", []))
    return req


def _releases_apply(state, params, req, caller):
    if state.is_released(req["package"], req["version"]):
        raise conflict("already_released", "release exists")
    state.add_release(req["package"], req["version"], req["text"], req["needs"], req["needs_text"])
    return 201, {"release": {"ecosystem": req["ecosystem"], "package": split_key(req["package"])[1],
                             "version": req["text"], "day": req["day"], "requires": req["needs_text"]}}


def _yanks_validate(body):
    schema.obj(body, ("package", "version", "day"), ("ecosystem",))
    return _release_ref(body)


def _yanks_apply(state, params, req, caller):
    if not state.is_released(req["package"], req["version"]):
        raise conflict("unknown_release", "release is not known")
    if (req["package"], req["version"]) in state.yanked:
        raise conflict("already_yanked", "release is already yanked")
    state.add_yank(req["package"], req["version"])
    released = state.release_text[(req["package"], req["version"])]
    return 200, {"yank": {"ecosystem": req["ecosystem"], "package": split_key(req["package"])[1],
                          "version": released, "day": req["day"]}}


def _advisories_validate(body):
    schema.obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"), ("ecosystem",))
    eco, package = schema.package_ref(body)
    keys, texts = schema.ranges(eco, body["ranges"])
    return {"advisory_id": schema.ident(body["advisory_id"], "advisory_id"), "package": package,
            "ranges": keys, "range_text": texts,
            "severity": schema.integer(body["severity"], 0, 100, "severity"),
            "likelihood": schema.integer(body["likelihood"], 0, 1000, "likelihood"),
            "day": schema.day(body["day"])}


def _advisories_apply(state, params, req, caller):
    if req["advisory_id"] in state.advisories:
        raise conflict("already_exists", "advisory exists")
    advisory = {k: req[k] for k in ("advisory_id", "package", "ranges", "range_text", "severity", "likelihood")}
    advisory.update(published_day=req["day"], exploited_day=None, exploited_seq=0, amended_day=None,
                    withdrawn_day=None, versions=[(state.seq, req["day"], advisory["ranges"],
                                                   advisory["range_text"], advisory["severity"], False)])
    state.add_advisory(advisory)
    state.open_for_advisory(advisory, req["day"])
    return 201, {"advisory": state.advisory_view(advisory)}


def _exploited_validate(body):
    schema.obj(body, ("day",), ("since",))
    day = schema.day(body["day"])
    since = schema.integer(body["since"], 0, day, "since") if "since" in body else day
    return {"day": day, "since": since}


def _exploited_apply(state, params, req, caller):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["withdrawn_day"] is not None:
        raise conflict("withdrawn", "advisory is withdrawn")
    if advisory["exploited_day"] is not None:
        raise conflict("already_exploited", "advisory already flagged")
    if req["since"] < advisory["published_day"]:
        raise conflict("before_publication", "exploitation cannot begin before publication")
    state.mark_exploited(advisory, req["since"])
    return 200, {"advisory": state.advisory_view(advisory)}


def _amend_validate(body, state, params):
    schema.obj(body, ("day",), ("ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    req = {"day": schema.day(body["day"]), "ranges": None, "texts": None, "severity": None}
    if "ranges" in body:
        req["ranges"], req["texts"] = schema.ranges(
            split_key(state.advisories[params["advisory_id"]]["package"])[0], body["ranges"])
    if "severity" in body:
        req["severity"] = schema.integer(body["severity"], 0, 100, "severity")
    return req


def _amend_apply(state, params, req, caller):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["withdrawn_day"] is not None:
        raise conflict("withdrawn", "advisory is withdrawn")
    state.revise_advisory(advisory, req["day"], req["ranges"], req["texts"], req["severity"])
    return 200, {"advisory": state.advisory_view(advisory)}


def _withdraw_validate(body):
    schema.obj(body, ("day",))
    return {"day": schema.day(body["day"])}


def _withdraw_apply(state, params, req, caller):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["withdrawn_day"] is not None:
        raise conflict("withdrawn", "advisory is withdrawn")
    state.revise_advisory(advisory, req["day"], withdrawn=True)
    return 200, {"advisory": state.advisory_view(advisory)}


def _acceptance_validate(body):
    schema.obj(body, ("deployment_id", "advisory_id", "until", "day"))
    day = schema.day(body["day"])
    return {"deployment_id": schema.ident(body["deployment_id"], "deployment_id"),
            "advisory_id": schema.ident(body["advisory_id"], "advisory_id"), "day": day,
            "until": schema.integer(body["until"], day, None, "until")}


def _acceptance_apply(state, params, req, caller):
    dep = state.deployments.get(req["deployment_id"])
    if dep is None or (caller_kind(caller) == "team" and caller != "team:" + dep["team_id"]):
        raise not_found("unknown deployment")
    if req["advisory_id"] not in state.exposures.get(req["deployment_id"], {}):
        raise conflict("not_exposed", "the deployment has no open exposure to that advisory")
    state.add_acceptance(req["deployment_id"], req["advisory_id"], req["day"], req["until"])
    return 201, {"acceptance": {"deployment_id": req["deployment_id"], "advisory_id": req["advisory_id"],
                                "from": req["day"], "until": req["until"]}}


def _advisory_read(state, caller, params, query):
    return 200, {"advisory": state.advisory_view(state.advisories[params["advisory_id"]])}


# ---- deployments --------------------------------------------------------------
def _scan_validate(body):
    schema.obj(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    packages = {}
    for item in body["packages"]:
        schema.obj(item, ("package", "version"), ("ecosystem",))
        eco, package = schema.package_ref(item)
        if package in packages:
            raise invalid("package listed twice")
        packages[package] = (schema.version(eco, item["version"]), item["version"])
    return {"day": schema.day(body["day"]), "packages": packages}


def _scan_apply(state, params, req, caller):
    for name, (version, _) in req["packages"].items():
        if not state.is_released(name, version):
            raise conflict("unknown_release", "release is not known")
    state.apply_scan(params["deployment_id"], req["packages"], req["day"])
    return 200, {"deployment": state.deployment_view(params["deployment_id"])}


def _change_validate(body):
    schema.obj(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    req = {"day": schema.day(body["day"])}
    if "criticality" in body:
        req["criticality"] = schema.criticality(body["criticality"])
    if "windows" in body:
        req["windows"] = schema.windows(body["windows"])
    return req


def _change_apply(state, params, req, caller):
    state.apply_change(params["deployment_id"], req["day"], req.get("criticality"), req.get("windows"))
    return 200, {"deployment": state.deployment_view(params["deployment_id"])}


def _deployment_read(state, caller, params, query):
    return 200, {"deployment": state.deployment_view(params["deployment_id"], _as_of(state, query))}


# ---- exposures ----------------------------------------------------------------
def _single(query, name):
    values = query.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise invalid("%s given more than once" % name)
    return values[0]


def _day_text(text, low, high, what):
    """A day written without sign, spaces or leading zeros, from `low` to `high`; days of any size stay exact."""
    plausible = re.fullmatch(r"0|[1-9][0-9]*", text) and len(text) <= len(str(high))
    day = int(text) if plausible else -1
    if not low <= day <= high:
        raise invalid("%s must be a day from %d to %d" % (what, low, high))
    return day


def _as_of(state, query):
    """The day to read, or None for now: an integer from the first day that can be read back
    to the highest accepted day."""
    text = _single(query, "as_of")
    return None if text is None else _day_text(text, state.history_floor, state.day, "as_of")


def _known(state, query, as_of):
    """The day whose end the reader knew things at, or None: from as_of (at least the first day
    that can be known) up to the highest accepted day."""
    text = _single(query, "known")
    if text is None:
        return None
    if as_of is None:
        raise invalid("known needs as_of")
    return _day_text(text, max(as_of, state.known_floor), state.day, "known")


def _exposures_read(state, caller, params, query):
    dep_id = _single(query, "deployment_id")
    limit_text, after_text = _single(query, "limit"), _single(query, "after")
    eco_text = _single(query, "ecosystem")
    prefix = None if eco_text is None else schema.ecosystem(eco_text) + "/"
    if dep_id is None:
        order = state.team_deployments[caller[5:]] if caller_kind(caller) == "team" \
            else state.deployment_order
    else:
        _deployment_of(state, caller, {"deployment_id": dep_id})
        order = [dep_id]
    limit = 100
    if limit_text is not None:
        if not re.fullmatch(r"[0-9]{1,6}", limit_text) or not 1 <= int(limit_text) <= 500:
            raise invalid("limit must be 1 to 500")
        limit = int(limit_text)
    after = None
    if after_text is not None:
        parts = after_text.split("/")
        if len(parts) != 2:
            raise invalid("after must be <deployment_id>/<advisory_id>")
        after = (schema.ident(parts[0]), schema.ident(parts[1]))
    as_of = _as_of(state, query)
    known = _known(state, query, as_of)
    return 200, _page(state, order, after, limit, prefix, as_of, known)


def _page(state, order, after, limit, prefix, as_of, known):
    out = []
    day = state.day if as_of is None else as_of
    cut = state.cut(known)
    for dep_id in order[bisect_left(order, after[0]) if after else 0:]:
        for adv_id, opened in state.exposures_at(dep_id, day, cut):
            if after and (dep_id, adv_id) <= after:
                continue
            if prefix and not state.advisories[adv_id]["package"].startswith(prefix):
                continue
            if len(out) == limit:
                return {"exposures": out, "has_more": True}
            out.append(state.exposure_view(dep_id, adv_id, opened, day, cut))
    return {"exposures": out, "has_more": False}


# ---- plans and summary ---------------------------------------------------------
def _plan_validate(body):
    schema.obj(body, ("day", "slots"))
    return {"day": schema.day(body["day"]), "slots": schema.integer(body["slots"], 0, 1000, "slots")}


def _upgrade_view(state, dep_id, package, version):
    ecosystem, name = split_key(package)
    return {"deployment_id": dep_id, "ecosystem": ecosystem, "package": name,
            "version": state.release_text[(package, version)]}


def _plan_apply(state, params, req, caller):
    if req["day"] in state.plans:
        raise conflict("already_planned", "a plan exists for this day")
    chosen = state.planner(state, req["day"], req["slots"])
    plan = {"day": req["day"], "slots": req["slots"],
            "upgrades": [_upgrade_view(state, d, p, v) for d, p, v in chosen]}
    state.set_plan(req["day"], plan)
    return 201, {"plan": plan}


def _plan_restore(state, params, req, response, caller):
    state.set_plan(req["day"], response["plan"])


def _freeze_validate(body):
    schema.obj(body, ("deployment_id", "from", "until", "day"))
    day = schema.day(body["day"])
    start = schema.integer(body["from"], day, None, "from")
    return {"deployment_id": schema.ident(body["deployment_id"], "deployment_id"), "from": start,
            "until": schema.integer(body["until"], start, None, "until"), "day": day}


def _freeze_apply(state, params, req, caller):
    dep = state.deployments.get(req["deployment_id"])
    if dep is None or (caller_kind(caller) == "team" and caller != "team:" + dep["team_id"]):
        raise not_found("unknown deployment")
    state.add_freeze(req["deployment_id"], req["from"], req["until"])
    return 201, {"freeze": {k: req[k] for k in ("deployment_id", "from", "until", "day")}}


def _summary_read(state, caller, params, query):
    as_of = _as_of(state, query)
    known = _known(state, query, as_of)
    return 200, state.summary() if as_of is None else state.summary_at(as_of, known)


TEAM_OPS = ("team", "ops")
ROUTES = [
    Route("tokens", "POST", r"/tokens", ("ops",), validate=_tokens_validate, apply=_tokens_apply),
    Route("releases", "POST", r"/releases", ("feed",), validate=_releases_validate, apply=_releases_apply),
    Route("advisories", "POST", r"/advisories", ("feed",), validate=_advisories_validate,
          apply=_advisories_apply),
    Route("exploited", "POST", r"/advisories/(?P<advisory_id>[^/]+)/exploited", ("feed",),
          resolve=_advisory_exists, validate=_exploited_validate, apply=_exploited_apply),
    Route("amendments", "POST", r"/advisories/(?P<advisory_id>[^/]+)/amendments", ("feed",),
          resolve=_advisory_exists, validate=_amend_validate, apply=_amend_apply),
    Route("withdrawal", "POST", r"/advisories/(?P<advisory_id>[^/]+)/withdrawal", ("feed",),
          resolve=_advisory_exists, validate=_withdraw_validate, apply=_withdraw_apply),
    Route("advisory", "GET", r"/advisories/(?P<advisory_id>[^/]+)", ("ops",),
          resolve=_advisory_exists, read=_advisory_read),
    Route("scans", "POST", r"/deployments/(?P<deployment_id>[^/]+)/scans", ("scanner",),
          resolve=_deployment_of, validate=_scan_validate, apply=_scan_apply, late=True),
    Route("changes", "POST", r"/deployments/(?P<deployment_id>[^/]+)/changes", ("ops",),
          resolve=_deployment_of, validate=_change_validate, apply=_change_apply),
    Route("deployment", "GET", r"/deployments/(?P<deployment_id>[^/]+)", TEAM_OPS,
          resolve=_deployment_of, read=_deployment_read),
    Route("exposures", "GET", r"/exposures", TEAM_OPS, read=_exposures_read),
    Route("yanks", "POST", r"/yanks", ("feed",), validate=_yanks_validate, apply=_yanks_apply),
    Route("acceptances", "POST", r"/acceptances", TEAM_OPS, validate=_acceptance_validate, apply=_acceptance_apply),
    Route("freezes", "POST", r"/freezes", TEAM_OPS, validate=_freeze_validate, apply=_freeze_apply),
    Route("plans", "POST", r"/plans", ("ops",), validate=_plan_validate, apply=_plan_apply,
          restore=_plan_restore),
    Route("summary", "GET", r"/summary", ("ops",), read=_summary_read),
]
BY_NAME = {route.name: route for route in ROUTES}


def match(method, path):
    """(route, path params, path_known) for a request line."""
    known = False
    for route in ROUTES:
        found = route.pattern.fullmatch(path)
        if found:
            known = True
            if route.method == method:
                return route, found.groupdict(), True
    return None, {}, known
