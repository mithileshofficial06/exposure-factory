set -e
cd /mnt/d/Projects/2-In-Progress/exposure-factory/stage-4
docker rm -f s4-srv >/dev/null 2>&1 || true
docker build -q -t exposure-s4 . >/dev/null
docker volume rm -f s4-data >/dev/null 2>&1 || true
docker run -d --name s4-srv --cpus 2 -m 3g -e PORT=8080 -p 18090:8080 -v s4-data:/data exposure-s4 >/dev/null
for i in $(seq 60); do curl -sf localhost:18090/health >/dev/null && break; sleep 0.5; done
