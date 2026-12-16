"""Exposures over time.

Requests are ordered by day, and requests of one day by the order they were accepted. A deployment
runs, at a moment, what its last scan up to then reported; an advisory has the ranges and severity
of its last amendment up to then. An exposure is a stretch of moments over which a deployment runs
a version inside what its advisory covers.

Late scans rewrite what is known about earlier days, and `known` asks what was known after only
the first requests had been accepted. So everything derived is kept as versioned facts: an
interval [start, end) of days (end None: still open) that was created by the accepted request
number `seq_from` and ended by request number `seq_to` (None: still true). A request's number is
its place in the order of acceptance; the state after the first `cut` requests holds the facts with
seq_from < cut <= seq_to (seq_to None: any cut). `log_days[i]` is the highest day among the
first i+1 requests, so the cut for `known` is a bisection.
"""
from bisect import bisect_right

import json

from .graph import tops
from .packages import split_key
from .rules import fix_window, in_ranges

LATE = 14               # a scan may be dated this many days before the highest accepted day
START, END, FROM, UNTIL = 0, 1, 2, 3     # fields of a fact


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _by_day(entry):
    return entry[0]


class History:
    """The part of the state that keeps exposures, their past and what was known when."""

    def init_history(self):
        self.log_days = [0]          # the baseline (a reset, or an import) is request 0
        self.facts = {}              # dep_id -> {advisory_id -> [[start, end, seq_from, seq_until], ...]}
        self.fact_rev = {}           # dep_id -> grows with every change of its facts (export cache)
        self.fact_dirty = set()      # deployments whose facts changed since their text was written
        self.facts_json = {}         # dep_id -> (fact revision, the facts as canonical text), for exports
        self.accepts = {}            # (dep_id, advisory_id) -> [(from, until, seq)]
        self.accepted_by_dep = {}    # dep_id -> {advisory_id}
        self.baseline_closed = {}    # dep_id -> [[advisory_id, start, end]] exposures an imported document says had closed
        self.baseline_open = {}      # dep_id -> {advisory_id -> opened day} of exposures open at an import
        self.known_floor = 0         # `known` may not be earlier than this (an import has no earlier requests)
        self.late_floor = 0          # a scan may not be dated earlier than this (after an import)
        self._past_via = {}

    # ---- the order of acceptance --------------------------------------
    @property
    def seq(self):
        """The number the request being applied will have if it is accepted."""
        return len(self.log_days)

    def accept(self, day):
        """Record an accepted request of that day and raise the highest accepted day."""
        self.log_days.append(max(self.log_days[-1], day))
        self.day = max(self.day, day)

    def cut(self, known):
        """How many requests (counted from the baseline) a read `known` days in includes."""
        return len(self.log_days) if known is None else bisect_right(self.log_days, known)

    def stale_before(self, late):
        """The lowest day a request may carry: scans may lag, imports set a floor."""
        return max(self.day - (LATE if late else 0), self.late_floor if late else 0)

    # ---- what was true at a day, as known at a cut --------------------
    def version_at(self, advisory, day, cut):
        """The advisory's last version (seq, day, ranges, range_text, severity, withdrawn) of day or
        earlier made by a request before the cut, or None."""
        versions = advisory["versions"]
        index = bisect_right(versions, day, key=lambda v: v[1])
        while index and versions[index - 1][0] >= cut:
            index -= 1
        return versions[index - 1] if index else None

    def scan_at(self, dep, day, cut):
        """The deployment's last scan entry (day, seq, packages, texts) of day or earlier, made
        by a request before the cut, or None."""
        log = dep["scan_log"]
        index = bisect_right(log, day, key=_by_day)
        while index and log[index - 1][1] >= cut:
            index -= 1
        return log[index - 1] if index else None

    def change_at(self, dep, day, cut):
        log = dep["change_log"]
        index = bisect_right(log, day, key=_by_day)
        while index and log[index - 1][1] >= cut:
            index -= 1
        return log[index - 1] if index else log[0]

    def accepted_until(self, dep_id, adv_id, day, cut):
        """The highest `until` among the acceptances that cover the day, or None."""
        best = None
        for start, until, seq in self.accepts.get((dep_id, adv_id), ()):
            if start <= day <= until and seq < cut and (best is None or until > best):
                best = until
        return best

    def exploited_on(self, advisory, day, cut):
        return advisory["exploited_day"] is not None and advisory["exploited_day"] <= day \
            and advisory["exploited_seq"] < cut

    # ---- the exposures of a deployment at a day -----------------------
    def exposures_at(self, dep_id, day, cut):
        """[(advisory id, opened day)] of the exposures that hold at the end of `day` by what was
        known after the first `cut` requests, sorted by advisory id."""
        if cut >= len(self.log_days) and day >= self.day:
            return sorted((adv, opened) for adv, (opened, _) in self.exposures.get(dep_id, {}).items())
        found = []
        for adv_id, facts in self.facts.get(dep_id, {}).items():
            for fact in facts:
                if fact[START] <= day and (fact[END] is None or day < fact[END]) \
                        and fact[FROM] < cut and (fact[UNTIL] is None or fact[UNTIL] >= cut):
                    found.append((adv_id, fact[START]))
                    break
        found.sort()
        return found

    def facts_changed(self, dep_id):
        self.fact_rev[dep_id] = self.fact_rev.get(dep_id, 0) + 1
        self.fact_dirty.add(dep_id)

    def flush_facts(self):
        """Write out, as canonical text for exports, the facts of the deployments that changed (done as
        requests are answered so that an export has nothing left to do for them)."""
        for dep_id in self.fact_dirty:
            if dep_id in self.facts:
                self.facts_json[dep_id] = (self.fact_rev.get(dep_id, 0), canonical(self.facts[dep_id]))
        self.fact_dirty.clear()

    # ---- keeping facts ------------------------------------------------
    def _open_fact(self, dep_id, adv_id, start, seq):
        self.facts.setdefault(dep_id, {}).setdefault(adv_id, []).append([start, None, seq, None])
        self.facts_changed(dep_id)

    def _close_fact(self, dep_id, adv_id, end, seq):
        """The open interval of the pair ends at `end`: the open fact stops being true and, when the
        interval was not empty, a closed one takes its place."""
        for fact in self.facts[dep_id][adv_id]:
            if fact[UNTIL] is None and fact[END] is None:
                fact[UNTIL] = seq
                if fact[START] < end:
                    self.facts[dep_id][adv_id].append([fact[START], end, seq, None])
                self.facts_changed(dep_id)
                return
        raise KeyError(adv_id)

    def covers(self, advisory, version):
        """Whether the advisory covers the version now."""
        return advisory["withdrawn_day"] is None and in_ranges(version, advisory["ranges"])

    def _set_open(self, dep_id, adv_id, opened, advisory):
        self.exposures.setdefault(dep_id, {})[adv_id] = (opened, opened + fix_window(advisory["severity"]))

    def _drop_open(self, dep_id, adv_id):
        del self.exposures[dep_id][adv_id]
        if not self.exposures[dep_id]:
            del self.exposures[dep_id]

    # ---- changes that arrive in order (the last in the order of moments) ----
    def open_for_advisory(self, advisory, day):
        """A published advisory: every deployment running a covered version is exposed from now."""
        adv_id = advisory["advisory_id"]
        for dep_id, dep in self.deployments.items():
            version = dep["packages"].get(advisory["package"])
            if version is not None and self.covers(advisory, version):
                self._set_open(dep_id, adv_id, day, advisory)
                self._open_fact(dep_id, adv_id, day, self.seq)
                self.touch_deployment(dep_id)

    def advisory_changed(self, advisory, day):
        """An amendment or a withdrawal, made now: exposures stop or start, and fix-by days move."""
        adv_id, seq = advisory["advisory_id"], self.seq
        for dep_id, dep in self.deployments.items():
            version = dep["packages"].get(advisory["package"])
            if version is None:
                continue
            was = self.exposures.get(dep_id, {}).get(adv_id)
            holds = self.covers(advisory, version)
            if was is not None and not holds:
                self._close_fact(dep_id, adv_id, day, seq)
                self._drop_open(dep_id, adv_id)
            elif was is None and holds:
                self._set_open(dep_id, adv_id, day, advisory)
                self._open_fact(dep_id, adv_id, day, seq)
            elif was is not None:
                self._set_open(dep_id, adv_id, was[0], advisory)
            else:
                continue
            self.touch_deployment(dep_id)

    def scan_in_order(self, dep_id, old, new, day):
        """A scan that is the last in the order of moments: compare what the deployment ran with what
        it runs, for the advisories of the packages involved."""
        seq, exposures = self.seq, self.exposures.get(dep_id, {})
        for package in set(old) | set(new):
            for adv_id in self.advisories_by_package.get(package, ()):
                advisory = self.advisories[adv_id]
                version = new.get(package)
                holds = version is not None and self.covers(advisory, version)
                was = adv_id in exposures
                if was and not holds:
                    self._close_fact(dep_id, adv_id, day, seq)
                    self._drop_open(dep_id, adv_id)
                    exposures = self.exposures.get(dep_id, {})
                elif holds and not was:
                    self._set_open(dep_id, adv_id, day, advisory)
                    self._open_fact(dep_id, adv_id, day, seq)
                    exposures = self.exposures[dep_id]

    # ---- a scan that arrives late: work the deployment out again ------
    def rebuild_deployment(self, dep_id):
        """Replay every scan of the deployment and every version of the advisories on the packages it
        ever ran, in the order of moments, and bring the facts in line with the result."""
        dep, seq = self.deployments[dep_id], self.seq
        inherited = self.baseline_open.get(dep_id, {})   # exposures an imported document says were open already
        events, packages_ever = [], {self.advisories[a]["package"] for a in inherited}
        for day, scan_seq, packages, _ in dep["scan_log"]:
            events.append((day, scan_seq, 0, packages))
            packages_ever.update(packages)
        for package in packages_ever:
            for adv_id in self.advisories_by_package.get(package, ()):
                for version in self.advisories[adv_id]["versions"]:
                    events.append((version[1], version[0], 1, (adv_id, version)))
        events.sort(key=lambda event: event[:2])
        running, cover, started, intervals = None, {}, dict(inherited), {}
        for day, _, kind, payload in events:
            if kind == 0:
                touched = {a for p in set(running or ()) | set(payload) for a in self.advisories_by_package.get(p, ())}
                if running is None:       # the first scan we know of: it speaks for the exposures inherited before it
                    touched |= set(inherited)
                running = payload
            else:
                adv_id, version = payload
                cover[adv_id] = None if version[5] else version[2]
                touched = {adv_id}
            if running is None:           # nothing is known of what ran before the first scan
                continue
            for adv_id in touched:
                ranges = cover.get(adv_id)
                installed = running.get(self.advisories[adv_id]["package"])
                holds = ranges is not None and installed is not None and in_ranges(installed, ranges)
                if holds and adv_id not in started:
                    started[adv_id] = day
                elif not holds and adv_id in started:
                    begin = started.pop(adv_id)
                    if begin < day:
                        intervals.setdefault(adv_id, []).append((begin, day))
        for adv_id, begin in started.items():
            intervals.setdefault(adv_id, []).append((begin, None))
        first_scan = dep["scan_log"][0][0] if dep["scan_log"] else None
        for adv_id, start, end in self.baseline_closed.get(dep_id, ()):
            spans = intervals.setdefault(adv_id, [])
            for index, (a, b) in enumerate(spans):
                overlaps = a < end and start < (b if b is not None else float("inf"))
                continues = a == first_scan and start < a <= end      # the history we hold begins inside the stretch
                if overlaps or continues:
                    spans[index] = (min(a, start), b)       # the imported stretch began earlier: keep its opened day
                    break
            else:
                spans.append((start, end))
        self._replace_facts(dep_id, intervals, seq)

    def _replace_facts(self, dep_id, intervals, seq):
        """Make the facts that are true now the given intervals: facts no longer true stop at `seq`,
        new intervals start at it."""
        facts = self.facts.setdefault(dep_id, {})
        changed = False
        for adv_id in set(facts) | set(intervals):
            alive = {(f[START], f[END]): f for f in facts.get(adv_id, ()) if f[UNTIL] is None}
            wanted = set(intervals.get(adv_id, ()))
            for key, fact in alive.items():
                if key not in wanted:
                    fact[UNTIL] = seq
                    changed = True
            for start, end in sorted(wanted - set(alive)):
                facts.setdefault(adv_id, []).append([start, end, seq, None])
                changed = True
        if changed:
            self.facts_changed(dep_id)
        self.exposures.pop(dep_id, None)
        for adv_id, spans in intervals.items():
            for start, end in spans:
                if end is None:
                    self._set_open(dep_id, adv_id, start, self.advisories[adv_id])
        self.touch_deployment(dep_id)
