"""In-memory fleet state: deployments, releases, advisories, exposures, plans."""
from bisect import insort

from . import schema
from .errors import invalid
from .packages import sort_key, split_key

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
        self.role_token = {}
        self.team_token = {}
        self.token_owner = {}
        self.seen_tokens = set()
        self.deployments = {}
        self.deployment_order = []
        self.team_deployments = {}
        self.releases = {}       # package key -> sorted canonical version keys
        self.release_text = {}   # (package key, version key) -> version as released
        self.yanked = set()      # (package key, version key)
        self.yank_count = {}     # package key -> number of its yanked releases
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}
        self.plans = {}
        self.target_cache = {}
        self.pair_cache = {}
        self.package_rev = {}
        self.idempotency = {}
        self._summary_parts = {}
        self.dep_rev = {}
        self.exploit_rev = 0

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
            team_id = schema.ident(item["team_id"], "team_id")
            if dep_id in state.deployments or team_id not in state.team_token:
                raise invalid("duplicate deployment or unknown team")
            state.deployments[dep_id] = {
                "deployment_id": dep_id, "team_id": item["team_id"],
                "criticality": schema.criticality(item["criticality"]),
                "windows": schema.windows(item["windows"]),
                "packages": {}, "texts": {}, "freezes": [], "last_scan_day": None}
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

    @property
    def initialised(self):
        return bool(self.role_token)

    def touch_deployment(self, dep_id):
        self.dep_rev[dep_id] = self.dep_rev.get(dep_id, 0) + 1

    # ---- tokens -------------------------------------------------------
    def replace_token(self, caller, token):
        table, key = (self.team_token, caller[5:]) if caller.startswith("team:") \
            else (self.role_token, caller)
        del self.token_owner[table[key]]
        table[key] = token
        self._register(token, caller)

    # ---- releases and advisories --------------------------------------
    def _bump(self, package):
        self.package_rev[package] = self.package_rev.get(package, 0) + 1

    def mark_exploited(self, advisory, day):
        advisory["exploited_day"] = day
        self.exploit_rev += 1
        self._bump(advisory["package"])

    def add_release(self, package, version, text):
        insort(self.releases.setdefault(package, []), version)
        self.release_text[(package, version)] = text
        self._bump(package)

    def is_released(self, package, version):
        return (package, version) in self.release_text

    def add_yank(self, package, version):
        self.yanked.add((package, version))
        self.yank_count[package] = self.yank_count.get(package, 0) + 1
        self._bump(package)

    def add_freeze(self, dep_id, start, until):
        self.deployments[dep_id]["freezes"].append((start, until))

    def is_frozen(self, dep, day):
        return any(start <= day <= until for start, until in dep["freezes"])

    def add_advisory(self, advisory):
        self.advisories[advisory["advisory_id"]] = advisory
        self.advisories_by_package.setdefault(advisory["package"], []).append(advisory["advisory_id"])
        self._bump(advisory["package"])

    def open_for_advisory(self, advisory, day):
        for dep_id, dep in self.deployments.items():
            version = dep["packages"].get(advisory["package"])
            if version is not None and in_ranges(version, advisory["ranges"]):
                self.exposures.setdefault(dep_id, {})[advisory["advisory_id"]] = (
                    day, day + fix_window(advisory["severity"]))
                self.touch_deployment(dep_id)

    # ---- scans --------------------------------------------------------
    def apply_scan(self, dep_id, packages, day):
        """packages: package key -> (version key, version text) as the scan wrote it."""
        dep = self.deployments[dep_id]
        dep["packages"] = {name: version for name, (version, _) in packages.items()}
        dep["texts"] = {name: text for name, (_, text) in packages.items()}
        dep["last_scan_day"] = day
        self.touch_deployment(dep_id)
        old = self.exposures.get(dep_id, {})
        new = {}
        for package, version in dep["packages"].items():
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
        ecosystem, package = split_key(advisory["package"])
        return {"advisory_id": advisory["advisory_id"], "ecosystem": ecosystem, "package": package,
                "ranges": advisory["range_text"],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"]}

    def deployment_view(self, dep_id):
        dep = self.deployments[dep_id]
        packages = []
        for key in sorted(dep["packages"], key=sort_key):
            ecosystem, package = split_key(key)
            packages.append({"ecosystem": ecosystem, "package": package, "version": dep["texts"][key]})
        return {"deployment_id": dep_id, "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": dep["windows"],
                "packages": packages, "last_scan_day": dep["last_scan_day"]}

    def exposure_view(self, dep_id, adv_id):
        opened, fix_by = self.exposures[dep_id][adv_id]
        advisory = self.advisories[adv_id]
        ecosystem, package = split_key(advisory["package"])
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": ecosystem,
                "package": package, "version": self.deployments[dep_id]["texts"][advisory["package"]],
                "opened_day": opened, "fix_by": fix_by,
                "exploited": advisory["exploited_day"] is not None, "overdue": self.day > fix_by}

    def weight(self, dep_id, adv_id, day):
        _, fix_by = self.exposures[dep_id][adv_id]
        advisory = self.advisories[adv_id]
        value = self.deployments[dep_id]["criticality"] * advisory["severity"]
        if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
            value *= 10
        return value * 5 if day > fix_by else value

    def summary(self):
        """Fleet totals as of the highest day, from per-deployment parts kept until they change."""
        total = [0, 0, 0, 0]
        for dep_id in self.exposures:
            part = self._deployment_summary(dep_id)
            for index in range(4):
                total[index] += part[index]
        return {"day": self.day, "open_exposures": total[0], "overdue": total[1],
                "exploited_open": total[2], "risk": total[3]}

    def _deployment_summary(self, dep_id):
        key = (self.dep_rev.get(dep_id, 0), self.exploit_rev, self.deployments[dep_id]["criticality"])
        cached = self._summary_parts.get(dep_id)
        if cached is not None and cached[0] == key and self.day <= cached[1]:
            return cached[2]
        count = overdue = exploited = risk = 0
        valid_until = float("inf")
        for adv_id, (_, fix_by) in self.exposures[dep_id].items():
            count += 1
            if self.day > fix_by:
                overdue += 1
            else:
                valid_until = min(valid_until, fix_by)
            exploited += self.advisories[adv_id]["exploited_day"] is not None
            risk += self.weight(dep_id, adv_id, self.day)
        part = (count, overdue, exploited, risk)
        self._summary_parts[dep_id] = (key, valid_until, part)
        return part
