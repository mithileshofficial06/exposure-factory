"""Plays the supplied simulator's 90-day quarters against a running service and prints each loss.

    python tests/quarter.py http://127.0.0.1:8080 [seeds] [--serve baseline|mine]

With --serve, starts an in-process HTTP server (this planner, or the job's starting policy)
and plays against that instead. Needs the simulator and httpx (the dark-factory virtualenv).
"""
import os
import sys
import tempfile
import threading

REFERENCE = r"D:\Projects\2-In-Progress\dark-factory\reference\starfield-buildathon-2026\challenges\exposure\test"
sys.path[:0] = [REFERENCE, os.path.join(os.path.dirname(__file__), "..")]

import world_1  # noqa: E402
import world_2  # noqa: E402


def serve(planner):
    from app.journal import Journal
    from app.planner import plan_upgrades
    from app.server import Server, make_handler
    from app.service import Service
    service = Service(Journal(tempfile.mkdtemp()), planner=plan_upgrades if planner == "mine" else baseline())
    server = Server(("127.0.0.1", 0), make_handler(service))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % server.server_address[1]


def baseline():
    from tests.baseline import starting_policy
    return starting_policy


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    mode = sys.argv[sys.argv.index("--serve") + 1] if "--serve" in sys.argv else None
    url = serve(mode) if mode else args[0]
    seeds = range(int(args[-1])) if len(args) > 1 else range(2)
    total = 0
    for seed in seeds:
        http = world_1.Http(url)
        world = world_2.World(world_2.make_quarter(seed), http, stage=2)
        http.reset(world.quarter["reset"])
        result = world.play()
        world_2.audit(world)
        total += result.loss
        print("seed %d: loss %d slowest %.3fs calls %d" % (seed, result.loss, http.slowest, http.calls), flush=True)
    print("total", total)


if __name__ == "__main__":
    main()
