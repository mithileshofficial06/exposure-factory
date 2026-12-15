import os, subprocess, time, socket, uuid, json
import httpx
import pytest

SRC = os.environ.get("EXAM_SRC", r"D:\Projects\2-In-Progress\exposure-factory\stage-2")
EXT_URL = os.environ.get("EXAM_URL")  # use an already running service (no restart tests)

T1, T2, FEED, SCAN, OPS = "tok-team-1", "tok-team-2", "tok-feed", "tok-scan", "tok-ops"
CFG = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Server:
    def __init__(self, ctx=None):
        self.container = None
        if EXT_URL and ctx is None:
            self.url = EXT_URL.rstrip("/")
            return
        ctx = ctx or SRC
        if not os.path.exists(os.path.join(ctx, "Dockerfile")) and os.path.exists(os.path.join(ctx, "stage-2", "Dockerfile")):
            ctx = os.path.join(ctx, "stage-2")
        self.tag = "exam-exposure:%s" % uuid.uuid4().hex[:8]
        b = subprocess.run(["docker", "build", "-t", self.tag, ctx], capture_output=True, text=True)
        if b.returncode != 0:
            raise RuntimeError("docker build failed:\n" + (b.stdout + b.stderr)[-2000:])
        self.port = _free_port()
        self.container = "exam-exposure-%s" % uuid.uuid4().hex[:8]
        r = subprocess.run(["docker", "run", "-d", "--name", self.container, "--cpus", "2", "--memory", "3g",
                            "-p", "%d:8080" % self.port, "-e", "PORT=8080", self.tag],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("docker run failed:\n" + r.stderr)
        self.url = "http://127.0.0.1:%d" % self.port
        self.wait_healthy()

    def wait_healthy(self, limit=60):
        t0 = time.time()
        while time.time() - t0 < limit:
            try:
                if httpx.get(self.url + "/health", timeout=2, trust_env=False).status_code == 200:
                    return time.time() - t0
            except Exception:
                pass
            time.sleep(0.25)
        raise RuntimeError("service not healthy within %ss" % limit)

    def kill9(self):
        if not self.container:
            pytest.skip("no container control")
        subprocess.run(["docker", "kill", "-s", "KILL", self.container], capture_output=True)

    def start(self):
        subprocess.run(["docker", "start", self.container], capture_output=True)
        return self.wait_healthy()

    def close(self):
        if self.container:
            subprocess.run(["docker", "rm", "-f", self.container], capture_output=True)
            subprocess.run(["docker", "rmi", "-f", self.tag], capture_output=True)


SERVER = None


def get_server():
    global SERVER
    if SERVER is None:
        SERVER = Server()
    return SERVER


@pytest.fixture(scope="session")
def server():
    s = get_server()
    yield s
    s.close()


@pytest.fixture()
def env(server):
    import helpers
    helpers.bind(server.url)
    helpers.reset(CFG)
    return server
