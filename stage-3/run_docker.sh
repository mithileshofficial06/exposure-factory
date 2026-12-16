set -e
cd /mnt/d/Projects/2-In-Progress/exposure-factory/stage-3
docker build -q -t exposure-s3 . >/dev/null
docker volume rm -f s3-data >/dev/null
docker rm -f s3-srv >/dev/null 2>&1 || true
docker run -d --name s3-srv --cpus 2 -m 3g -e PORT=8080 -p 18090:8080 -v s3-data:/data exposure-s3 >/dev/null
for i in $(seq 60); do curl -sf localhost:18090/health >/dev/null && break; sleep 0.5; done
curl -s localhost:18090/health
