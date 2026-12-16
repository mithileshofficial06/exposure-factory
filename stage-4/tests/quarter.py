"""Plays the supplied simulator's 90-day quarters against a running service and prints each loss.

    python tests/quarter.py http://127.0.0.1:8080 [--seeds 0,1] [--serve baseline|mine] [--profile standard|shared|staggered]

With --serve, starts an in-process HTTP server (this planner, or the job's starting policy)
and plays against that instead. Needs the simulator and httpx (the dark-factory virtualenv).
"""
import argparse
import time
import os
import sys
import tempfile
import threading

REFERENCE = r"D:\Projects\2-In-Progress\dark-factory\reference\starfield-buildathon-2026\challenges\exposure\test"
sys.path[:0] = [REFERENCE, os.path.join(os.path.dirname(__file__), "..")]

import world_1  # noqa: E402
import world_2  # noqa: E402
import world_3  # noqa: E402
import world_4  # noqa: E402


def serve(planner):
    import gc
    gc.set_threshold(5000, 20, 1000000)     # as the real server sets it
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
    parser = argparse.ArgumentParser()
    parser.add_argument("url", nargs="?")
    parser.add_argument("--seeds", default="0,1")
    parser.add_argument("--serve", choices=("mine", "baseline"))
    parser.add_argument("--profile", default="standard")
    parser.add_argument("--limit", type=float, default=0, help="seconds a request may take (default: the job's 1 s)")
    parser.add_argument("--largest", action="store_true", help="the largest quarter the data volume allows")
    options = parser.parse_args()
    url = serve(options.serve) if options.serve else options.url
    profile, seeds = options.profile, [int(n) for n in options.seeds.split(",")]
    total = 0
    for seed in seeds:
        slow = []
        http = world_1.Http(url, limit=options.limit or (120 if options.serve == "baseline" else world_1.REQUEST_LIMIT))
        timed = http._timed

        def watch(method, path, **kwargs):
            started = time.perf_counter()
            try:
                return timed(method, path, **kwargs)
            finally:
                if time.perf_counter() - started > 0.5:
                    slow.append((round(time.perf_counter() - started, 2), method, path))
        http._timed = watch
        world = world_4.World(world_4.make_quarter(seed, profile=profile, **(world_4.largest(profile) if options.largest else {})), http, stage=4)
        http.reset(world.quarter["reset"])
        result = world.play()
        started = time.perf_counter()        # an export asked for right after the last write
        http.client.get("/_test/export", timeout=30)
        print("cold export right after the last request: %.3fs" % (time.perf_counter() - started), flush=True)
        world_4.audit(world)
        total += result.loss
        print("requests over 0.5 s:", sorted(slow, reverse=True)[:12])
        print("seed %d: loss %d slowest %.3fs calls %d" % (seed, result.loss, http.slowest, http.calls), flush=True)
    print("total", total)


if __name__ == "__main__":
    main()
