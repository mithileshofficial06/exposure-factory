"""Stage 4 reference model: what the service should show, worked out moment by moment from the
log of accepted requests, written from the job text only."""
import vers
import model3
from helpers import fixby_off, weight


def cover(ad, revs, withdrawn, published):
    """ranges and severity of an advisory at the current moment, or None"""
    if not published or withdrawn:
        return None
    return revs[-1]


def compute(log, W, names, D, known=None, init=None):
    """log: accepted requests in acceptance order: dicts with k (kind) and day plus kind specific keys.
    Returns (exposures, summary, deployments) as shown for end of day D (as known at end of day `known`)."""
    if known is not None:
        cut = len(log)
        for i, e in enumerate(log):
            if e["day"] > known:
                cut = i
                break
        log = log[:cut]
    moments = sorted(((e["day"], i, e) for i, e in enumerate(log) if e["day"] <= D), key=lambda m: (m[0], m[1]))
    running = {d: {} for d in names}
    crit = dict(init["crit"])
    win = {d: list(w) for d, w in init["win"].items()}
    last_scan = {d: None for d in names}
    advs = {}            # id -> dict(eco, pkg, revs[(ranges,sev)], withdrawn, published)
    opened = {}
    for day, i, e in moments:
        k = e["k"]
        if k == "scan":
            running[e["dep"]] = dict(e["packages"])
            last_scan[e["dep"]] = day
        elif k == "change":
            if "criticality" in e:
                crit[e["dep"]] = e["criticality"]
            if "windows" in e:
                win[e["dep"]] = list(e["windows"])
        elif k == "advisory":
            advs[e["id"]] = {"eco": e["eco"], "pkg": e["pkg"], "revs": [(e["ranges"], e["severity"])], "withdrawn": False, "published": True,
                             "sevs": [(day, e["severity"])]}
        elif k == "amend":
            a = advs[e["id"]]
            rg, sv = a["revs"][-1]
            a["revs"].append((e.get("ranges", rg), e.get("severity", sv)))
            a["sevs"].append((day, a["revs"][-1][1]))
        elif k == "withdraw":
            advs[e["id"]]["withdrawn"] = True
        else:
            continue
        for d in names:
            for aid, a in advs.items():
                c = cover(a, a["revs"], a["withdrawn"], a["published"])
                key = (a["eco"], a["pkg"])
                v = running[d].get(key)
                holds = c is not None and v is not None and vers.inside(a["eco"], v, c[0])
                if holds and (d, aid) not in opened:
                    opened[(d, aid)] = day
                if not holds:
                    opened.pop((d, aid), None)
    flags = {}
    accept = {}
    for e in log:
        if e["k"] == "flag":
            flags[e["id"]] = e["since"] if e.get("since") is not None else e["day"]
        elif e["k"] == "accept":
            accept.setdefault((e["dep"], e["adv"]), []).append((e["day"], e["until"]))
    out, risk, over, expl = [], 0, 0, 0
    for (d, aid) in sorted(opened):
        a = advs[aid]
        key = (a["eco"], a["pkg"])
        sev = a["sevs"][-1][1]
        fb = opened[(d, aid)] + fixby_off(sev)
        ed = flags.get(aid)
        ed_eff = ed if ed is not None and ed <= D else None
        until = max((u for (f, u) in accept.get((d, aid), ()) if f <= D <= u), default=None)
        via = model3.via_of(W, running[d])[key]
        row = {"deployment_id": d, "advisory_id": aid, "ecosystem": key[0], "package": key[1], "version": running[d][key], "via": via,
               "opened_day": opened[(d, aid)], "fix_by": fb, "exploited": ed_eff is not None,
               "overdue": D > fb and until is None, "accepted_until": until}
        out.append(row)
        over += row["overdue"]
        expl += row["exploited"]
        if until is None:
            risk += weight(crit[d], sev, ed_eff, fb, D)
    summ = {"day": D, "open_exposures": len(out), "overdue": over, "exploited_open": expl, "risk": risk}
    deps = {}
    for d in names:
        deps[d] = {"criticality": crit[d], "windows": win[d], "running": dict(running[d]), "last_scan_day": last_scan[d]}
    return out, summ, deps
