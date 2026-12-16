TOKEN=$(curl -s localhost:18090/_test/export | python3 -c "import sys,json; print(json.load(sys.stdin)['reset']['ops_token'])")
echo "ops $TOKEN" >/dev/null
docker run --rm --network host python:3.12-slim python -c "
import time, urllib.request
for i in range(4):
    t=time.perf_counter(); n=len(urllib.request.urlopen('http://127.0.0.1:18090/_test/export').read()); print('export from separate container %.3fs' % (time.perf_counter()-t), n)
"
curl -s -o /tmp/b.json localhost:18090/_test/export; cp /tmp/b.json /mnt/d/Cache/Temp/big4.json
for i in 1 2; do curl -s -o /dev/null -w "import %{http_code} %{time_total}s\n" -X POST --data-binary @/tmp/b.json localhost:18090/_test/import; done
curl -s -o /tmp/c.json localhost:18090/_test/export; cmp /tmp/c.json /tmp/b.json && echo EXPORT_EQUALS_IMPORTED
docker kill -s KILL s4-srv >/dev/null; t0=$(date +%s.%N); docker start s4-srv >/dev/null
for i in $(seq 300); do curl -sf localhost:18090/health >/dev/null && break; sleep 0.2; done
echo "restart $(echo "$(date +%s.%N) - $t0" | bc) s"
curl -s -o /tmp/a.json localhost:18090/_test/export; cmp /tmp/a.json /tmp/b.json && echo IDENTICAL_AFTER_KILL
