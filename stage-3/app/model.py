"""In-memory fleet state: deployments, releases, advisories, exposures, plans."""
import json
from functools import lru_cache
from bisect import bisect_left, bisect_right, insort

from . import schema
from .errors import invalid
from .graph import tops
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


def canonical(value):
    """JSON text with sorted keys and no spaces: what exports are sealed over."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@lru_cache(maxsize=500000)
def _entry_json(key, text):
    ecosystem, package = split_key(key)
    return '{"ecosystem":%s,"package":%s,"version":%s}' % (
        json.dumps(ecosystem), json.dumps(package), json.dumps(text))


@lru_cache(maxsize=500000)
def closed_json(dep_id, adv_id, opened, closed, fix_by):
    return canonical({"deployment_id": dep_id, "advisory_id": adv_id, "opened_day": opened,
                      "closed_day": closed, "fix_by": fix_by})


def scan_json(day, packages, texts):
    """canonical({"day": day, "packages": listed_packages(packages, texts)}), built from cached pieces."""
    return '{"day":%d,"packages":[%s]}' % (
        day, ",".join(_entry_json(key, texts[key]) for key in sorted(packages, key=sort_key)))


def _last_before(log, day):
    """The last entry of a log kept in day order whose day is at most `day`, or None."""
    index = bisect_right(log, day, key=lambda entry: entry[0])
    return log[index - 1] if index else None


def caller_kind(caller):
    return "team" if caller.startswith("team:") else caller


class Blocks:
    """An append-only list of JSON texts kept as bytes in blocks of about a megabyte, so a document
    that contains them can be written out without joining or encoding them again."""
    SIZE = 1 << 20

    def __init__(self):
        self.full, self.tail, self.count = [], bytearray(), 0

    def append(self, text):
        if self.count:
            self.tail += b","
        self.tail += text.encode()
        self.count += 1
        if len(self.tail) >= self.SIZE:
            self.full.append(bytes(self.tail))
            self.tail = bytearray()

    def chunks(self):
        """The texts joined by commas, as a list of bytes."""
        return self.full + ([bytes(self.tail)] if self.tail else [])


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
        self.release_requires = {}       # (package key, version key) -> ((package key, low, high), ...)
        self.release_requires_text = {}  # the same, as the feed wrote it
        self.requirement_bounds = {}     # package key -> sorted versions that start or end a required range
        self.package_rev = {}            # package key -> grows with each of its releases and yanks
        self.search_cache = {}           # dep_id -> (stamp, {search -> result}) kept from plan to plan
        self.requirement_links = {}      # package key -> package keys that some release of either requires of the other
        self.yanked = set()      # (package key, version key)
        self.yank_count = {}     # package key -> number of its yanked releases
        self.advisories = {}
        self.advisories_by_package = {}
        self.exposures = {}
        self.plans = {}
        self.plan_json = {}          # day -> the plan as canonical text, for exports
        self.target_cache = {}
        self.idempotency = {}        # (caller, key) -> (path, body, status, response)
        self.revision = 0            # grows with every request journalled; exports are cached by it
        self.export_cache = None
        self.idempotency_json = Blocks()   # the same records as canonical JSON text, for exports
        self._summary_parts = {}
        self.dep_rev = {}
        self.exploit_rev = 0
        self.closed_exposures = {}   # dep_id -> [(advisory_id, opened, closed, fix_by)]
        self.history_floor = 0       # reads of the past start here (an import has no earlier past)
        self._via = {}
        self._via_past = {}
        self._summary_past = {}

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
                "packages": {}, "texts": {}, "freezes": [], "last_scan_day": None,
                "scan_log": [], "scan_json": Blocks(), "change_log": [(0, schema.criticality(item["criticality"]), list(item["windows"]))]}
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
    def mark_exploited(self, advisory, day):
        advisory["exploited_day"] = day
        self.exploit_rev += 1

    def add_release(self, package, version, text, needs=(), needs_text=()):
        insort(self.releases.setdefault(package, []), version)
        self.release_text[(package, version)] = text
        self.package_rev[package] = self.package_rev.get(package, 0) + 1
        if needs:
            self.release_requires[(package, version)] = tuple(needs)
            for required, low, high in needs:
                self.requirement_links.setdefault(required, set()).add(package)
                self.requirement_links.setdefault(package, set()).add(required)
                bounds = self.requirement_bounds.setdefault(required, [])
                for bound in (low, high):
                    if bound is not None:
                        place = bisect_left(bounds, bound)
                        if place == len(bounds) or bounds[place] != bound:
                            bounds.insert(place, bound)
        self.release_requires_text[(package, version)] = list(needs_text)

    def needs(self, package, version):
        return self.release_requires.get((package, version), ())

    def is_released(self, package, version):
        return (package, version) in self.release_text

    def add_yank(self, package, version):
        self.yanked.add((package, version))
        self.package_rev[package] = self.package_rev.get(package, 0) + 1
        self.yank_count[package] = self.yank_count.get(package, 0) + 1

    def add_freeze(self, dep_id, start, until):
        self.deployments[dep_id]["freezes"].append((start, until))

    def is_frozen(self, dep, day):
        return any(start <= day <= until for start, until in dep["freezes"])

    def add_advisory(self, advisory):
        self.advisories[advisory["advisory_id"]] = advisory
        self.advisories_by_package.setdefault(advisory["package"], []).append(advisory["advisory_id"])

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
        self.log_scan(dep, day)
        self.touch_deployment(dep_id)
        old = self.exposures.get(dep_id, {})
        new = {}
        for package, version in dep["packages"].items():
            for adv_id in self.advisories_by_package.get(package, ()):
                advisory = self.advisories[adv_id]
                if in_ranges(version, advisory["ranges"]):
                    new[adv_id] = old.get(adv_id) or (day, day + fix_window(advisory["severity"]))
        for adv_id, (opened, fix_by) in old.items():
            if adv_id not in new and opened < day:
                self.closed_exposures.setdefault(dep_id, []).append((adv_id, opened, day, fix_by))
        if new:
            self.exposures[dep_id] = new
        else:
            self.exposures.pop(dep_id, None)

    def set_plan(self, day, plan):
        self.plans[day] = plan
        self.plan_json[day] = canonical(plan)

    def log_scan(self, dep, day):
        """Keep what the deployment runs as of a scan, and that as canonical JSON text for exports."""
        packages, texts = dict(dep["packages"]), dict(dep["texts"])
        dep["scan_log"].append((day, packages, texts))
        dep["scan_json"].append(scan_json(day, packages, texts))

    def remember(self, caller, key, path, body, status, response):
        """Keep the first answer to a request, to repeat it."""
        self.idempotency[(caller, key)] = (path, body, status, response)
        self.idempotency_json.append(canonical(
            {"caller": caller, "key": key, "path": path, "body": body, "status": status, "response": response}))

    def apply_change(self, dep_id, day, criticality, windows):
        dep = self.deployments[dep_id]
        if criticality is not None:
            dep["criticality"] = criticality
        if windows is not None:
            dep["windows"] = windows
        dep["change_log"].append((day, dep["criticality"], list(dep["windows"])))
        self.touch_deployment(dep_id)

    # ---- views --------------------------------------------------------
    def advisory_view(self, advisory):
        ecosystem, package = split_key(advisory["package"])
        return {"advisory_id": advisory["advisory_id"], "ecosystem": ecosystem, "package": package,
                "ranges": advisory["range_text"],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"]}

    def deployment_view(self, dep_id, as_of=None):
        dep = self.deployments[dep_id]
        if as_of is None or as_of >= self.day:
            criticality, windows = dep["criticality"], dep["windows"]
            packages, texts, scan_day = dep["packages"], dep["texts"], dep["last_scan_day"]
        else:
            _, criticality, windows = _last_before(dep["change_log"], as_of)
            scan = _last_before(dep["scan_log"], as_of)
            scan_day, packages, texts = scan if scan else (None, {}, {})
        listed = []
        for key in sorted(packages, key=sort_key):
            ecosystem, package = split_key(key)
            listed.append({"ecosystem": ecosystem, "package": package, "version": texts[key]})
        return {"deployment_id": dep_id, "team_id": dep["team_id"],
                "criticality": criticality, "windows": windows,
                "packages": listed, "last_scan_day": scan_day}

    def via_of(self, dep_id):
        """Top-level packages reaching each package the deployment runs now."""
        key = self.dep_rev.get(dep_id, 0)
        cached = self._via.get(dep_id)
        if cached is None or cached[0] != key:
            cached = self._via[dep_id] = (key, tops(self.deployments[dep_id]["packages"], self.needs))
        return cached[1]

    def exposure_view(self, dep_id, adv_id, opened, fix_by, day):
        """One exposure as it stands at the end of `day` (the highest accepted day or an earlier one)."""
        advisory = self.advisories[adv_id]
        ecosystem, package = split_key(advisory["package"])
        if day >= self.day:
            text = self.deployments[dep_id]["texts"][advisory["package"]]
            via = self.via_of(dep_id)[advisory["package"]]
            day = self.day
        else:
            text, via = self._running_at(dep_id, advisory["package"], day)
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": ecosystem,
                "package": package, "version": text, "via": via,
                "opened_day": opened, "fix_by": fix_by, "exploited": exploited, "overdue": day > fix_by}

    def _running_at(self, dep_id, package, day):
        """(version text, top-level packages) of a package of the deployment as of the end of `day`."""
        log = self.deployments[dep_id]["scan_log"]
        index = bisect_right(log, day, key=lambda entry: entry[0]) - 1
        cached = self._via_past.get((dep_id, index))
        if cached is None:
            _, packages, texts = log[index]
            cached = self._via_past[(dep_id, index)] = (texts, tops(packages, self.needs))
        return cached[0][package], cached[1][package]

    # ---- the past -----------------------------------------------------
    def exposures_at(self, dep_id, day):
        """(advisory id, opened day, fix-by day) of the exposures open at the end of `day`, sorted."""
        found = [(adv, opened, fix_by) for adv, (opened, fix_by) in self.exposures.get(dep_id, {}).items()
                 if opened <= day]
        if day < self.day:
            found += [(adv, opened, fix_by) for adv, opened, closed, fix_by in self.closed_exposures.get(dep_id, ())
                      if opened <= day < closed]
        return sorted(found)

    def weight_at(self, dep_id, adv_id, fix_by, day):
        advisory = self.advisories[adv_id]
        value = _last_before(self.deployments[dep_id]["change_log"], day)[1] * advisory["severity"]
        if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
            value *= 10
        return value * 5 if day > fix_by else value

    def summary_at(self, day):
        if day >= self.day:
            return self.summary()
        if day in self._summary_past:      # a day that has ended never changes
            return self._summary_past[day]
        count = overdue = exploited = risk = 0
        for dep_id in self.deployment_order:
            for adv_id, _, fix_by in self.exposures_at(dep_id, day):
                exploit_day = self.advisories[adv_id]["exploited_day"]
                count += 1
                overdue += day > fix_by
                exploited += exploit_day is not None and exploit_day <= day
                risk += self.weight_at(dep_id, adv_id, fix_by, day)
        self._summary_past[day] = {"day": day, "open_exposures": count, "overdue": overdue,
                                   "exploited_open": exploited, "risk": risk}
        return self._summary_past[day]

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
