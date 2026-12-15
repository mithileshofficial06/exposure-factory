"""In-memory fleet state: deployments, releases, advisories, exposures, plans."""
from bisect import insort

from . import schema
from .errors import invalid

ROLES = ("feed", "scanner", "ops")


def fix_window(severity):
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def in_ranges(version, ranges):
    for low, high in ranges:
        if (low is None or version >= low) and (high is None or version < high):
            return True
    return False


def caller_kind(caller):
    return "team" if caller.startswith("team:") else caller


class State:
    def __init__(self):
        self.day = 0
        self.revision = 0
        self.role_token = {}
        self.team_token = {}
        self.token_owner = {}
        self.seen_tokens = set()
        self.deployments = {}
        self.deployment_order = []
        self.team_deployments = {}
        self.releases = {}
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}
        self.plans = {}
        self.target_cache = {}
        self.idempotency = {}
        self._summary = None

    # ---- construction -------------------------------------------------
    @classmethod
    def from_reset(cls, body):
        schema.obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        state = cls()
        if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
            raise invalid("teams and deployments must be lists")
        for role in ROLES:
            state._register(schema.token(body[role + "_token"]), role)
            state.role_token[role] = body[role + "_token"]
        for team in body["teams"]:
            schema.obj(team, ("team_id", "token"))
            team_id = schema.ident(team["team_id"], "team_id")
            if team_id in state.team_token:
                raise invalid("duplicate team_id")
            state._register(schema.token(team["token"]), "team:" + team_id)
            state.team_token[team_id] = team["token"]
            state.team_deployments[team_id] = []
        for item in body["deployments"]:
            schema.obj(item, ("deployment_id", "team_id", "criticality", "windows"))
            dep_id = schema.ident(item["deployment_id"], "deployment_id")
            if dep_id in state.deployments or item["team_id"] not in state.team_token:
                raise invalid("duplicate deployment or unknown team")
            state.deployments[dep_id] = {
                "deployment_id": dep_id, "team_id": item["team_id"],
                "criticality": schema.criticality(item["criticality"]),
                "windows": schema.windows(item["windows"]),
                "packages": {}, "last_scan_day": None}
            state.team_deployments[item["team_id"]].append(dep_id)
        state.deployment_order = sorted(state.deployments)
        for ids in state.team_deployments.values():
            ids.sort()
        return state

    def _register(self, token, caller):
        if token in self.token_owner:
            raise invalid("tokens must be unique")
        self.token_owner[token] = caller
        self.seen_tokens.add(token)

    def touch(self):
        self.revision += 1

    # ---- tokens -------------------------------------------------------
    def replace_token(self, caller, token):
        table, key = (self.team_token, caller[5:]) if caller.startswith("team:") \
            else (self.role_token, caller)
        del self.token_owner[table[key]]
        table[key] = token
        self._register(token, caller)

    # ---- releases and advisories --------------------------------------
    def add_release(self, package, version):
        insort(self.releases.setdefault(package, []), version)

    def is_released(self, package, version):
        return version in self.releases.get(package, ())

    def add_advisory(self, advisory):
        self.advisories[advisory["advisory_id"]] = advisory
        self.advisories_by_package.setdefault(advisory["package"], []).append(advisory["advisory_id"])

    def open_for_advisory(self, advisory, day):
        for dep_id, dep in self.deployments.items():
            version = dep["packages"].get(advisory["package"])
            if version is not None and in_ranges(version, advisory["ranges"]):
                self.exposures.setdefault(dep_id, {})[advisory["advisory_id"]] = (
                    day, day + fix_window(advisory["severity"]))

    # ---- scans --------------------------------------------------------
    def apply_scan(self, dep_id, packages, day):
        dep = self.deployments[dep_id]
        dep["packages"] = packages
        dep["last_scan_day"] = day
        old = self.exposures.get(dep_id, {})
        new = {}
        for package, version in packages.items():
            for adv_id in self.advisories_by_package.get(package, ()):
                advisory = self.advisories[adv_id]
                if in_ranges(version, advisory["ranges"]):
                    new[adv_id] = old.get(adv_id) or (day, day + fix_window(advisory["severity"]))
        if new:
            self.exposures[dep_id] = new
        else:
            self.exposures.pop(dep_id, None)

    # ---- views --------------------------------------------------------
    def advisory_view(self, advisory):
        return {"advisory_id": advisory["advisory_id"], "package": advisory["package"],
                "ranges": [{"introduced": None if low is None else schema.format_version(low),
                            "fixed": None if high is None else schema.format_version(high)}
                           for low, high in advisory["ranges"]],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"]}

    def deployment_view(self, dep_id):
        dep = self.deployments[dep_id]
        return {"deployment_id": dep_id, "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": dep["windows"],
                "packages": [{"package": name, "version": schema.format_version(dep["packages"][name])}
                             for name in sorted(dep["packages"])],
                "last_scan_day": dep["last_scan_day"]}

    def exposure_view(self, dep_id, adv_id):
        opened, fix_by = self.exposures[dep_id][adv_id]
        advisory = self.advisories[adv_id]
        version = self.deployments[dep_id]["packages"][advisory["package"]]
        return {"deployment_id": dep_id, "advisory_id": adv_id, "package": advisory["package"],
                "version": schema.format_version(version), "opened_day": opened, "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None, "overdue": self.day > fix_by}

    def weight(self, dep_id, adv_id, day):
        _, fix_by = self.exposures[dep_id][adv_id]
        advisory = self.advisories[adv_id]
        value = self.deployments[dep_id]["criticality"] * advisory["severity"]
        if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
            value *= 10
        return value * 5 if day > fix_by else value

    def summary(self):
        if self._summary is not None and self._summary[0] == self.revision:
            return self._summary[1]
        count = overdue = exploited = risk = 0
        for dep_id, exps in self.exposures.items():
            for adv_id, (_, fix_by) in exps.items():
                count += 1
                overdue += self.day > fix_by
                exploited += self.advisories[adv_id]["exploited_day"] is not None
                risk += self.weight(dep_id, adv_id, self.day)
        result = {"day": self.day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": exploited, "risk": risk}
        self._summary = (self.revision, result)
        return result
