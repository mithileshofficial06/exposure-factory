"""Run the sealed Stage 1 exam on three separate throwaway product mutations."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


MUTATIONS = (
    ("fix-by off by one", "model.py", "return 7\n", "return 8\n"),
    ("exploited weight regression", "model.py", "value *= 10", "value *= 9"),
    ("package order reversed", "model.py", 'sorted(dep["packages"])', 'sorted(dep["packages"], reverse=True)'),
)


def run(product, exam):
    caught = 0
    for name, file, old, new in MUTATIONS:
        with TemporaryDirectory(prefix="breaker-mutant-") as parent:
            mutant = Path(parent) / "stage-1"
            shutil.copytree(product, mutant, ignore=shutil.ignore_patterns("__pycache__"))
            target = mutant / "app" / file
            source = target.read_text(encoding="utf-8")
            assert source.count(old) == 1, (name, source.count(old))
            target.write_text(source.replace(old, new), encoding="utf-8")
            environment = {**os.environ, "EXAM_SRC": str(mutant)}
            environment.pop("EXAM_URL", None)
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "exam", "-q", "--maxfail=1"],
                cwd=exam, env=environment, text=True, capture_output=True,
            )
            output = result.stdout + result.stderr
            if result.returncode == 1 and "FAILED exam/" in output.replace(os.sep, "/"):
                caught += 1
            elif result.returncode != 0:
                raise RuntimeError(f"Exam infrastructure failure while testing {name}:\n{output}")
            print(f"{name}: exit {result.returncode}\n{output[-2800:]}", flush=True)
    print(f"Exam caught {caught} of {len(MUTATIONS)} mutations", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", type=Path)
    parser.add_argument("exam", type=Path)
    options = parser.parse_args()
    run(options.product, options.exam)

