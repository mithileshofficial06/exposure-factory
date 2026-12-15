"""Run the sealed exam on three separate disposable Stage 2 mutations."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

MUTATIONS = (
    ("incorrect wren numeric ordering", "versions.py", "identifiers.append((1, int(identifier)))",
     "identifiers.append((-1, int(identifier)))", "test_5_ecosystems.py"),
    ("release freeze one day early", "model.py", "start <= day <= until",
     "start <= day < until", "test_6_plans2.py"),
    ("ignore ecosystem filter", "routes.py",
     'prefix = None if eco_text is None else schema.ecosystem(eco_text) + "/"',
     'prefix = None if eco_text is None else (schema.ecosystem(eco_text) and None)', "test_5_ecosystems.py"),
)


def run(product, exam):
    caught = 0
    for name, source, old, new, preferred in MUTATIONS:
        with TemporaryDirectory(prefix="breaker-s2-mutant-") as parent:
            mutant = Path(parent) / "stage-2"
            shutil.copytree(product, mutant, ignore=shutil.ignore_patterns("__pycache__"))
            target = mutant / "app" / source
            code = target.read_text(encoding="utf-8")
            assert code.count(old) == 1, (name, code.count(old))
            target.write_text(code.replace(old, new), encoding="utf-8")
            env = {**os.environ, "EXAM_SRC": str(mutant)}
            env.pop("EXAM_URL", None)
            tests = sorted((exam / "exam").glob("test_*.py"), key=lambda p: (p.name != preferred, p.name))
            args = [sys.executable, "-m", "pytest", "--maxfail=1", *map(str, tests)]
            result = subprocess.run(args, cwd=exam, env=env, text=True, capture_output=True)
            output = result.stdout + result.stderr
            if result.returncode == 1 and "FAILED exam/" in output.replace(os.sep, "/"):
                caught += 1
            elif result.returncode != 0:
                raise RuntimeError(f"Infrastructure failure on {name}:\n{output[-4000:]}")
            print(f"{name}: exit={result.returncode}\n{output[-1800:]}", flush=True)
    print(f"Exam caught {caught}/{len(MUTATIONS)} mutations", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("product", type=Path)
    parser.add_argument("exam", type=Path)
    args = parser.parse_args()
    run(args.product, args.exam)
