"""The API operations. Reads and writes are plain functions of (state, ...)."""
import re
from bisect import bisect_left

from . import schema
from .errors import ApiError, conflict, invalid, not_found
from .model import caller_kind


class Route:
    def __init__(self, name, method, pattern, roles, *, resolve=None, validate=None,
                 apply=None, read=None, restore=None):
        self.name, self.method, self.roles = name, method, roles
        self.pattern = re.compile(pattern)
        self.resolve, self.validate = resolve, validate
        self.apply, self.read, self.restore = apply, read, restore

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


def _tokens_apply(state, params, req):
    if req["team_id"] is not None and req["team_id"] not in state.team_token:
        raise not_found("unknown team")
    if req["token"] in state.seen_tokens:
        raise conflict("token_taken", "token is or was held")
    caller = "team:" + req["team_id"] if req["target"] == "team" else req["target"]
    state.replace_token(caller, req["token"])
    return 200, {"token": {"team_id": req["team_id"], "day": req["day"]}}


# ---- releases and advisories ----------------------------------------------
def _releases_validate(body):
    schema.obj(body, ("package", "version", "day"))
    return {"package": schema.package_name(body["package"]), "version": schema.version(body["version"]),
            "day": schema.day(body["day"]), "text": body["version"]}


def _releases_apply(state, params, req):
    if state.is_released(req["package"], req["version"]):
        raise conflict("already_released", "release exists")
    state.add_release(req["package"], req["version"])
    return 201, {"release": {"package": req["package"], "version": req["text"], "day": req["day"]}}


def _advisories_validate(body):
    schema.obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    return {"advisory_id": schema.ident(body["advisory_id"], "advisory_id"),
            "package": schema.package_name(body["package"]), "ranges": schema.ranges(body["ranges"]),
            "severity": schema.integer(body["severity"], 0, 100, "severity"),
            "likelihood": schema.integer(body["likelihood"], 0, 1000, "likelihood"),
            "day": schema.day(body["day"])}


def _advisories_apply(state, params, req):
    if req["advisory_id"] in state.advisories:
        raise conflict("already_exists", "advisory exists")
    advisory = {k: req[k] for k in ("advisory_id", "package", "ranges", "severity", "likelihood")}
    advisory.update(published_day=req["day"], exploited_day=None)
    state.add_advisory(advisory)
    state.open_for_advisory(advisory, req["day"])
    return 201, {"advisory": state.advisory_view(advisory)}


def _exploited_validate(body):
    schema.obj(body, ("day",))
    return {"day": schema.day(body["day"])}


def _exploited_apply(state, params, req):
    advisory = state.advisories[params["advisory_id"]]
    if advisory["exploited_day"] is not None:
        raise conflict("already_exploited", "advisory already flagged")
    state.mark_exploited(advisory, req["day"])
    return 200, {"advisory": state.advisory_view(advisory)}


def _advisory_read(state, caller, params, query):
    return 200, {"advisory": state.advisory_view(state.advisories[params["advisory_id"]])}


# ---- deployments --------------------------------------------------------------
def _scan_validate(body):
    schema.obj(body, ("day", "packages"))
    if not isinstance(body["packages"], list):
        raise invalid("packages must be a list")
    packages = {}
    for item in body["packages"]:
        schema.obj(item, ("package", "version"))
        name = schema.package_name(item["package"])
        if name in packages:
            raise invalid("package listed twice")
        packages[name] = schema.version(item["version"])
    return {"day": schema.day(body["day"]), "packages": packages}


def _scan_apply(state, params, req):
    for name, version in req["packages"].items():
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


def _change_apply(state, params, req):
    dep = state.deployments[params["deployment_id"]]
    dep.update({k: req[k] for k in ("criticality", "windows") if k in req})
    return 200, {"deployment": state.deployment_view(params["deployment_id"])}


def _deployment_read(state, caller, params, query):
    return 200, {"deployment": state.deployment_view(params["deployment_id"])}


# ---- exposures ----------------------------------------------------------------
def _single(query, name):
    values = query.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise invalid("%s given more than once" % name)
    return values[0]


def _exposures_read(state, caller, params, query):
    dep_id = _single(query, "deployment_id")
    limit_text, after_text = _single(query, "limit"), _single(query, "after")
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
    return 200, _page(state, order, after, limit)


def _page(state, order, after, limit):
    out = []
    for dep_id in order[bisect_left(order, after[0]) if after else 0:]:
        for adv_id in sorted(state.exposures.get(dep_id, ())):
            if after and (dep_id, adv_id) <= after:
                continue
            if len(out) == limit:
                return {"exposures": out, "has_more": True}
            out.append(state.exposure_view(dep_id, adv_id))
    return {"exposures": out, "has_more": False}


# ---- plans and summary ---------------------------------------------------------
def _plan_validate(body):
    schema.obj(body, ("day", "slots"))
    return {"day": schema.day(body["day"]), "slots": schema.integer(body["slots"], 0, 1000, "slots")}


def _plan_apply(state, params, req):
    if req["day"] in state.plans:
        raise conflict("already_planned", "a plan exists for this day")
    chosen = state.planner(state, req["day"], req["slots"])
    plan = {"day": req["day"], "slots": req["slots"],
            "upgrades": [{"deployment_id": d, "package": p, "version": schema.format_version(v)}
                         for d, p, v in chosen]}
    state.plans[req["day"]] = plan
    return 201, {"plan": plan}


def _plan_restore(state, params, req, response):
    state.plans[req["day"]] = response["plan"]


def _summary_read(state, caller, params, query):
    return 200, state.summary()


TEAM_OPS = ("team", "ops")
ROUTES = [
    Route("tokens", "POST", r"/tokens", ("ops",), validate=_tokens_validate, apply=_tokens_apply),
    Route("releases", "POST", r"/releases", ("feed",), validate=_releases_validate, apply=_releases_apply),
    Route("advisories", "POST", r"/advisories", ("feed",), validate=_advisories_validate,
          apply=_advisories_apply),
    Route("exploited", "POST", r"/advisories/(?P<advisory_id>[^/]+)/exploited", ("feed",),
          resolve=_advisory_exists, validate=_exploited_validate, apply=_exploited_apply),
    Route("advisory", "GET", r"/advisories/(?P<advisory_id>[^/]+)", ("ops",),
          resolve=_advisory_exists, read=_advisory_read),
    Route("scans", "POST", r"/deployments/(?P<deployment_id>[^/]+)/scans", ("scanner",),
          resolve=_deployment_of, validate=_scan_validate, apply=_scan_apply),
    Route("changes", "POST", r"/deployments/(?P<deployment_id>[^/]+)/changes", ("ops",),
          resolve=_deployment_of, validate=_change_validate, apply=_change_apply),
    Route("deployment", "GET", r"/deployments/(?P<deployment_id>[^/]+)", TEAM_OPS,
          resolve=_deployment_of, read=_deployment_read),
    Route("exposures", "GET", r"/exposures", TEAM_OPS, read=_exposures_read),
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
