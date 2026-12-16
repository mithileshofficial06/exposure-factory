"""In-memory fleet state: deployments, releases, advisories, exposures, plans."""
import json
from functools import lru_cache
from bisect import bisect_left, bisect_right, insort

from . import schema
from .errors import invalid
from .graph import tops
from .history import History
from .packages import sort_key, split_key
from .rules import fix_window, in_ranges  # noqa: F401  (re-exported)

ROLES = ("feed", "scanner", "ops")


def canonical(value):
    """JSON text with sorted keys and no spaces: what exports are sealed over."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@lru_cache(maxsize=500000)
def _entry_json(key, text):
    ecosystem, package = split_key(key)
    return '{"ecosystem":%s,"package":%s,"version":%s}' % (
        json.dumps(ecosystem), json.dumps(package), json.dumps(text))


def scan_json(day, seq, packages, texts):
    """canonical({"day": day, "packages": [...], "seq": seq}), built from cached pieces."""
    return '{"day":%d,"packages":[%s],"seq":%d}' % (
        day, ",".join(_entry_json(key, texts[key]) for key in sorted(packages, key=sort_key)), seq)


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


class State(History):
    def __init__(self):
        self.day = 0
        self.init_history()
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
        self.advisory_rev = {}           # package key -> grows with every change of its advisories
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
        self.history_floor = 0       # reads of the past start here (an import has no earlier past)
        self._via = {}
        self._via_past = {}
        self._summary_past = {}
        self.facts_json = {}         # dep_id -> (fact revision, the facts as canonical text), for exports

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
                "scan_log": [], "scan_json": Blocks(),
                "change_log": [(0, 0, schema.criticality(item["criticality"]), list(item["windows"]))]}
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
    def mark_exploited(self, advisory, since):
        advisory["exploited_day"] = since
        advisory["exploited_seq"] = self.seq
        self.exploit_rev += 1
        for dep_id in self.exposures:
            self.touch_deployment(dep_id)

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
        self.bump_advisories(advisory["package"])

    def bump_advisories(self, package):
        """What an advisory covers or is worth changed: caches of the package's releases are stale."""
        self.advisory_rev[package] = self.advisory_rev.get(package, 0) + 1

    def revise_advisory(self, advisory, day, ranges=None, range_text=None, severity=None, withdrawn=False):
        """An amendment (new ranges and/or severity) or a withdrawal, made now."""
        if withdrawn:
            advisory["withdrawn_day"] = day
        else:
            advisory["amended_day"] = day
            if ranges is not None:
                advisory["ranges"], advisory["range_text"] = ranges, range_text
            if severity is not None:
                advisory["severity"] = severity
        advisory["versions"].append((self.seq, day, advisory["ranges"], advisory["range_text"],
                                     advisory["severity"], withdrawn or advisory["withdrawn_day"] is not None))
        self.bump_advisories(advisory["package"])
        self.advisory_changed(advisory, day)

    def add_acceptance(self, dep_id, adv_id, day, until):
        self.accepts.setdefault((dep_id, adv_id), []).append((day, until, self.seq))
        self.accepted_by_dep.setdefault(dep_id, set()).add(adv_id)
        self.touch_deployment(dep_id)

    def accepted_now(self, dep_id, adv_id, day):
        """The highest `until` of the acceptances that cover `day` (any request so far), or None."""
        return self.accepted_until(dep_id, adv_id, day, len(self.log_days))

    # ---- scans --------------------------------------------------------
    def apply_scan(self, dep_id, packages, day):
        """packages: package key -> (version key, version text) as the scan wrote it. A scan dated
        before the highest accepted day is late: it counts from its own day until the next scan, and
        what is known about the days since is worked out again."""
        dep = self.deployments[dep_id]
        new = {name: version for name, (version, _) in packages.items()}
        texts = {name: text for name, (_, text) in packages.items()}
        old = dict(dep["packages"])
        last = day >= self.day            # the last in the order of moments
        index = bisect_right(dep["scan_log"], day, key=lambda entry: entry[0])
        dep["scan_log"].insert(index, (day, self.seq, new, texts))
        dep["scan_json"].append(scan_json(day, self.seq, new, texts))
        if index == len(dep["scan_log"]) - 1:
            dep["packages"], dep["texts"], dep["last_scan_day"] = dict(new), dict(texts), day
        self.touch_deployment(dep_id)
        if last and index == len(dep["scan_log"]) - 1:
            self.scan_in_order(dep_id, old, new, day)
        else:
            self.rebuild_deployment(dep_id)

    def set_plan(self, day, plan):
        self.plans[day] = plan
        self.plan_json[day] = canonical(plan)

    def log_scan(self, dep, day):
        """Keep what the deployment runs as of an imported scan (the baseline request), and that as text."""
        packages, texts = dict(dep["packages"]), dict(dep["texts"])
        dep["scan_log"].append((day, 0, packages, texts))
        dep["scan_json"].append(scan_json(day, 0, packages, texts))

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
        dep["change_log"].append((day, self.seq, dep["criticality"], list(dep["windows"])))
        self.touch_deployment(dep_id)

    # ---- views --------------------------------------------------------
    def advisory_view(self, advisory):
        ecosystem, package = split_key(advisory["package"])
        return {"advisory_id": advisory["advisory_id"], "ecosystem": ecosystem, "package": package,
                "ranges": advisory["range_text"],
                "severity": advisory["severity"], "likelihood": advisory["likelihood"],
                "published_day": advisory["published_day"],
                "exploited_day": advisory["exploited_day"],
                "amended_day": advisory["amended_day"], "withdrawn_day": advisory["withdrawn_day"]}

    def deployment_view(self, dep_id, as_of=None):
        dep = self.deployments[dep_id]
        if as_of is None or as_of >= self.day:
            criticality, windows = dep["criticality"], dep["windows"]
            packages, texts, scan_day = dep["packages"], dep["texts"], dep["last_scan_day"]
        else:
            _, _, criticality, windows = self.change_at(dep, as_of, len(self.log_days))
            scan = self.scan_at(dep, as_of, len(self.log_days))
            scan_day, packages, texts = (scan[0], scan[2], scan[3]) if scan else (None, {}, {})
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

    def running_at(self, dep_id, package, day, cut):
        """(version text, top-level packages) of a package of the deployment at the end of `day`,
        by what was known after the first `cut` requests."""
        dep = self.deployments[dep_id]
        if cut >= len(self.log_days) and day >= self.day:
            return dep["texts"][package], self.via_of(dep_id)[package]
        scan = self.scan_at(dep, day, cut)
        cached = self._via_past.get((dep_id, scan[1]))
        if cached is None:
            cached = self._via_past[(dep_id, scan[1])] = (scan[3], tops(scan[2], self.needs))
        return cached[0][package], cached[1][package]

    def exposure_view(self, dep_id, adv_id, opened, day, cut=None):
        """One exposure as it stands at the end of `day` (the highest accepted day or an earlier one),
        by what was known after the first `cut` requests (None: all of them)."""
        cut = len(self.log_days) if cut is None else cut
        advisory = self.advisories[adv_id]
        ecosystem, package = split_key(advisory["package"])
        text, via = self.running_at(dep_id, advisory["package"], day, cut)
        fix_by = opened + fix_window(self.version_at(advisory, day, cut)[4])
        accepted = self.accepted_until(dep_id, adv_id, day, cut)
        return {"deployment_id": dep_id, "advisory_id": adv_id, "ecosystem": ecosystem,
                "package": package, "version": text, "via": via,
                "opened_day": opened, "fix_by": fix_by,
                "exploited": self.exploited_on(advisory, day, cut),
                "overdue": accepted is None and day > fix_by, "accepted_until": accepted}

    def summary_at(self, day, known=None):
        """Counts and risk of the fleet at the end of `day`, by what was known after the first
        requests (those up to the first with a day after `known`)."""
        cut = self.cut(known)
        if known is None and day >= self.day:
            return self.summary()
        key = (day, cut)
        cached = self._summary_past.get(key)
        if cached is not None and cached[0] == self.revision:
            return cached[1]
        count = overdue = exploited = risk = 0
        window, flags = {}, {}
        for dep_id in self.deployment_order:
            dep_facts = self.facts.get(dep_id)
            if not dep_facts:
                continue
            crit = self.change_at(self.deployments[dep_id], day, cut)[2]
            for adv_id, facts in dep_facts.items():
                for fact in facts:
                    if not (fact[0] <= day and (fact[1] is None or day < fact[1])
                            and fact[2] < cut and (fact[3] is None or fact[3] >= cut)):
                        continue
                    if adv_id not in window:
                        advisory = self.advisories[adv_id]
                        severity = self.version_at(advisory, day, cut)[4]
                        window[adv_id] = (fix_window(severity), severity)
                        flags[adv_id] = self.exploited_on(advisory, day, cut)
                    fix_by = fact[0] + window[adv_id][0]
                    count += 1
                    exploited += flags[adv_id]
                    if adv_id in self.accepted_by_dep.get(dep_id, ()) \
                            and self.accepted_until(dep_id, adv_id, day, cut) is not None:
                        break
                    late = day > fix_by
                    overdue += late
                    risk += crit * window[adv_id][1] * (10 if flags[adv_id] else 1) * (5 if late else 1)
                    break
        result = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": exploited, "risk": risk}
        self._summary_past[key] = (self.revision, result)
        return result

    def weight(self, dep_id, adv_id, day):
        """Weight (§11) of an open exposure on `day`; an accepted exposure weighs nothing."""
        if self.accepted_now(dep_id, adv_id, day) is not None:
            return 0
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
            exploited += self.advisories[adv_id]["exploited_day"] is not None
            accepted = self.accepted_now(dep_id, adv_id, self.day) if dep_id in self.accepted_by_dep else None
            if accepted is not None:
                valid_until = min(valid_until, accepted)
                continue
            if self.day > fix_by:
                overdue += 1
            else:
                valid_until = min(valid_until, fix_by)
            risk += self.weight(dep_id, adv_id, self.day)
        part = (count, overdue, exploited, risk)
        self._summary_parts[dep_id] = (key, valid_until, part)
        return part
