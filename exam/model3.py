"""Stage 3 reference model, written from the job text only."""
import itertools
import vers


def find_release(texts, eco, ver):
    for t in texts:
        if vers.same(eco, t, ver):
            return t
    return None


class World:
    """releases: (eco,pkg) -> {text: requires}   requires: list of (reqpkg, range)"""
    def __init__(self):
        self.releases = {}
        self.yanked = set()     # (eco,pkg,text) as released

    def texts(self, k):
        return list(self.releases.get(k, {}))

    def reqs(self, eco, pkg, ver):
        t = find_release(self.texts((eco, pkg)), eco, ver)
        return [] if t is None else self.releases[(eco, pkg)][t]

    def is_yanked(self, eco, pkg, text):
        return (eco, pkg, text) in self.yanked


def holds(eco, F, req):
    p, r = req
    return (eco, p) in F and vers.inside(eco, F[(eco, p)], [r])


def valid_set(W, running, ups):
    """running: {(eco,pkg): text}; ups: {(eco,pkg): text}.  Rule 3, second and third sentences, for one deployment."""
    F = dict(running)
    for k, v in ups.items():
        if k not in running or vers.cmp(k[0], v, running[k]) <= 0:
            return False
        if v not in W.releases.get(k, {}) or W.is_yanked(k[0], k[1], v):
            return False
        F[k] = v
    for k in ups:
        for req in W.reqs(k[0], k[1], F[k]):
            if not holds(k[0], F, req):
                return False
    for q in F:
        for (rp, rr) in W.reqs(q[0], q[1], F[q]):
            if (q[0], rp) in ups and not holds(q[0], F, (rp, rr)):
                return False
    return True


def slots_of(all_ups):
    """all_ups: list of (dep, eco, pkg, text)"""
    used, reps = set(), {}
    for d, eco, pkg, v in all_ups:
        if eco == "plain":
            used.add(("plain", d, pkg, v))
        else:
            lst = reps.setdefault((eco, pkg), [])
            r = next((x for x in lst if vers.same(eco, v, x)), None)
            if r is None:
                lst.append(v); r = v
            used.add((eco, pkg, r))
    return len(used)


def via_of(W, running):
    """running: {(eco,pkg): text} for one deployment -> {(eco,pkg): [names]}"""
    edges = {k: [] for k in running}
    required = set()
    for k, v in running.items():
        for (rp, rr) in W.reqs(k[0], k[1], v):
            t = (k[0], rp)
            if t in running:
                edges[k].append(t)
                required.add(t)
    tops = [k for k in running if k not in required]
    out = {k: set() for k in running}
    for t in tops:
        seen, stack = set(), [t]
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x)
            stack.extend(edges[x])
        for x in seen:
            out[x].add(t[1])
    return {k: sorted(v) for k, v in out.items()}


def candidate_sets(W, running, skip, limit=4000):
    """all non-empty valid upgrade sets of one deployment over packages not in `skip`"""
    keys = [k for k in running if k not in skip]
    opts = []
    for k in keys:
        o = [None]
        for t in W.releases.get(k, {}):
            if vers.cmp(k[0], t, running[k]) > 0 and not W.is_yanked(k[0], k[1], t):
                o.append(t)
        opts.append(o)
    n = 1
    for o in opts:
        n *= len(o)
    assert n <= limit * 50, n
    for combo in itertools.product(*opts):
        S = {k: v for k, v in zip(keys, combo) if v is not None}
        if S:
            yield S
