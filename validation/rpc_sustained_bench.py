#!/usr/bin/env python3
"""validation/rpc_sustained_bench.py -- Sustained multi-worker RPC p50/p95/p99
latency & throughput benchmark comparing bmc vs Bitcoin Core over loopback.

Example:
  python3 validation/rpc_sustained_bench.py \
      --url http://127.0.0.1:8331 --cookie /path/to/.cookie \
      --workers 32 --duration 15 --blockhash <hash>
"""
import argparse
import base64
import http.client
import json
import statistics
import threading
import time
import urllib.parse


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def run_bench(url, auth_header, method, params, workers, duration_s):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8332
    payload = json.dumps({"jsonrpc": "1.0", "id": "b", "method": method, "params": params}).encode()
    headers = {
        "Authorization": auth_header,
        "Content-Type": "text/plain",
        "Connection": "keep-alive",
    }

    stop_at = time.monotonic() + duration_s
    latencies = []
    errors = [0]
    lock = threading.Lock()

    def worker():
        local_lat = []
        local_err = 0
        conn = http.client.HTTPConnection(host, port, timeout=30)
        while time.monotonic() < stop_at:
            t0 = time.perf_counter()
            try:
                conn.request("POST", "/", body=payload, headers=headers)
                resp = conn.getresponse()
                body = resp.read()
                t1 = time.perf_counter()
                if resp.status == 200 and b'"error":null' in body:
                    local_lat.append((t1 - t0) * 1000.0)
                else:
                    local_err += 1
            except Exception:
                local_err += 1
                try:
                    conn.close()
                except Exception:
                    pass
                conn = http.client.HTTPConnection(host, port, timeout=30)
        try:
            conn.close()
        except Exception:
            pass
        with lock:
            latencies.extend(local_lat)
            errors[0] += local_err

    t_start = time.monotonic()
    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = max(time.monotonic() - t_start, 1e-6)

    latencies.sort()
    n = len(latencies)
    rps = n / elapsed
    return {
        "method": method,
        "workers": workers,
        "duration_s": round(elapsed, 2),
        "ok": n,
        "errors": errors[0],
        "rps": round(rps, 1),
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "max_ms": round(latencies[-1], 2) if latencies else 0.0,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--cookie", required=True)
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--blockhash", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    raw_cookie = open(args.cookie, "r", encoding="utf-8").read().strip()
    auth = "Basic " + base64.b64encode(raw_cookie.encode()).decode()

    suite = [
        ("getblockchaininfo", []),
        ("getpeerinfo", []),
        ("getmempoolinfo", []),
        ("getchaintips", []),
    ]
    if args.blockhash:
        suite.append(("getblock", [args.blockhash, 1]))

    results = []
    for method, params in suite:
        r = run_bench(args.url, auth, method, params, args.workers, args.duration)
        results.append(r)
        if not args.json:
            print(
                f"{r['method']:20s} w={r['workers']:2d} ok={r['ok']:6d} err={r['errors']:2d} "
                f"rps={r['rps']:8.1f} p50={r['p50_ms']:6.2f}ms p95={r['p95_ms']:6.2f}ms "
                f"p99={r['p99_ms']:6.2f}ms max={r['max_ms']:6.2f}ms"
            )
    if args.json:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
