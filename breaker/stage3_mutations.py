"""Measure detection against three Stage 3 mutations."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

MUTATIONS = (
    ("drop dependency paths", "graph.py", "via[key].add(split_key(top)[1])", "pass"),
    ("count later exploit flags historically", "model.py",
     'exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day',
     'exploited = advisory["exploited_day"] is not None'),
    ("ignore requirements on upgraded packages", "planner.py",
     "for holder, low, high in self.reverse.get(dep_key, ()):",
     "for holder, low, high in ():"),
)


def run(product, exam):
    found = 0
    for label, source, old, new in MUTATIONS:
        with TemporaryDirectory(prefix="breaker-s3-mutant-") as parent:
            mutant = Path(parent) / "stage-3"
            shutil.copytree(product, mutant, ignore=shutil.ignore_patterns("__pycache__"))
            target = mutant / "app" / source
            text = target.read_text(encoding="utf-8")
            assert text.count(old) == 1, (label, text.count(old))
            target.write_text(text.replace(old, new), encoding="utf-8")
            env = {**os.environ, "EXAM_SRC": str(mutant), "EXAM_LIMIT": "3"}
            env.pop("EXAM_URL", None)
            paths = sorted((exam / "exam").glob("test_*.py"), key=lambda p: (p.name != "test_8_stage3.py", p.name))
            result = subprocess.run([sys.executable, "-m", "pytest", "--maxfail=1", *map(str, paths)],
                                    cwd=exam, env=env, text=True, capture_output=True)
            output = result.stdout + result.stderr
            if result.returncode == 1 and "FAILED exam/" in output.replace(os.sep, "/"):
                found += 1
            elif result.returncode != 0:
                raise RuntimeError(f"Infrastructure failure on {label}:\n{output[-4000:]}")
            print(f"{label}: exit={result.returncode}\n{output[-1800:]}", flush=True)
    print(f"Exam caught {found}/{len(MUTATIONS)} mutations", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", type=Path)
    parser.add_argument("exam", type=Path)
    opts = parser.parse_args()
    run(opts.product, opts.exam)
