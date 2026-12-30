"""
V2 E1 Reproducible Head-to-Head Protocol Benchmark Harness
(Aether-Helix vs VLESS+Reality / Hysteria2 / AmneziaWG / Direct baseline).

Follows docs/plans/IMPROVEMENT_PLAN_V2.md §3 & §8 (E1):
  - Interleaves trials across all configured endpoints in shuffled round-robin blocks
    so network drift does not bias one transport over another.
  - Measures connect/TTFB latency (p50, p95), HTTP download throughput (Mbps),
    success rate with 95% Wilson confidence interval, and error breakdown.
  - Supports HTTP proxy (`http://127.0.0.1:10809`), SOCKS5 proxy (`socks5h://...` via curl),
    or direct interface (`direct`), using `curl` so TLS/HTTP2 stack is identical across
    every compared protocol!

Example (same VPS, alternating Helix vs VLESS+Reality vs Hysteria2):
  python tools/bench/e1_compare.py \
      --arm helix=http://127.0.0.1:10809 \
      --arm vless_reality=socks5h://127.0.0.1:10818 \
      --arm hysteria2=socks5h://127.0.0.1:10828 \
      --trials 20 \
      --ttfb-url https://www.gstatic.com/generate_204 \
      --dl-url https://speed.cloudflare.com/__down?bytes=2000000 \
      --out docs/research/experiments/e1_results.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


def wilson_ci_95(successes: int, total: int) -> Tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def percentile(vals: List[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * q
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def validate_http_url(url: str) -> str:
    """Validate that a probe target is an http/https URL safe to pass to curl (OP-10)."""
    url = url.strip()
    if not url or url.startswith("-") or any(c.isspace() or ord(c) < 0x20 for c in url):
        raise ValueError(f"invalid probe URL: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"probe URL must use http or https scheme with host: {url!r}")
    return url


def validate_proxy(proxy: str) -> str:
    """Validate that a proxy argument cannot inject curl CLI flags (OP-10)."""
    proxy = proxy.strip()
    if not proxy or proxy.lower() == "direct":
        return proxy
    if proxy.startswith("-") or any(c.isspace() or ord(c) < 0x20 for c in proxy):
        raise ValueError(f"invalid proxy specification: {proxy!r}")
    if "://" in proxy:
        parsed = urlparse(proxy)
        if parsed.scheme.lower() not in ("http", "https", "socks4", "socks4a", "socks5", "socks5h") or not parsed.netloc:
            raise ValueError(f"unsupported proxy URL scheme/host: {proxy!r}")
    return proxy


def run_curl_probe(proxy: str, url: str, timeout_sec: float) -> Dict[str, Any]:
    url = validate_http_url(url)
    proxy = validate_proxy(proxy)
    cmd = [
        "curl",
        "-sS",
        "-o",
        os.devnull,
        "--max-time",
        str(timeout_sec),
        "--connect-timeout",
        str(min(timeout_sec, 6.0)),
        "-w",
        "%{http_code} %{time_connect} %{time_starttransfer} %{time_total} %{size_download} %{speed_download}",
    ]
    if proxy and proxy.lower() != "direct":
        cmd.extend(["-x", proxy])
    cmd.extend(["--", url])
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 3.0)
    except subprocess.TimeoutExpired:
        return {"ok": False, "err": "timeout", "wall_ms": round((time.monotonic() - t0) * 1000.0, 1)}
    wall_ms = (time.monotonic() - t0) * 1000.0
    parts = proc.stdout.strip().split()
    if proc.returncode != 0 or len(parts) < 6:
        return {
            "ok": False,
            "err": (proc.stderr.strip() or f"curl_rc_{proc.returncode}")[:120],
            "wall_ms": round(wall_ms, 1),
        }
    code = int(parts[0])
    t_conn_ms = float(parts[1]) * 1000.0
    t_ttfb_ms = float(parts[2]) * 1000.0
    t_tot_ms = float(parts[3]) * 1000.0
    size_b = int(float(parts[4]))
    speed_mbps = (float(parts[5]) * 8.0) / 1_000_000.0
    ok = 200 <= code < 400
    return {
        "ok": ok,
        "http_code": code,
        "connect_ms": round(t_conn_ms, 2),
        "ttfb_ms": round(t_ttfb_ms, 2),
        "total_ms": round(t_tot_ms, 2),
        "bytes": size_b,
        "mbps": round(speed_mbps, 3),
        "wall_ms": round(wall_ms, 1),
    }


def summarize_arm(ttfb_runs: List[Dict[str, Any]], dl_runs: List[Dict[str, Any]]) -> Dict[str, Any]:
    ok_ttfb = [r for r in ttfb_runs if r.get("ok")]
    ok_dl = [r for r in dl_runs if r.get("ok")]
    ci_lo, ci_hi = wilson_ci_95(len(ok_ttfb), len(ttfb_runs))
    ttfbs = [r["ttfb_ms"] for r in ok_ttfb]
    mbps = [r["mbps"] for r in ok_dl]
    return {
        "ttfb_trials": len(ttfb_runs),
        "ttfb_success": len(ok_ttfb),
        "ttfb_success_rate": round(len(ok_ttfb) / max(1, len(ttfb_runs)), 4),
        "ttfb_wilson95": [round(ci_lo, 4), round(ci_hi, 4)],
        "ttfb_p50_ms": round(percentile(ttfbs, 0.50), 1),
        "ttfb_p95_ms": round(percentile(ttfbs, 0.95), 1),
        "dl_trials": len(dl_runs),
        "dl_success": len(ok_dl),
        "dl_p50_mbps": round(percentile(mbps, 0.50), 2),
        "dl_mean_mbps": round(statistics.mean(mbps), 2) if mbps else 0.0,
        "dl_p95_mbps": round(percentile(mbps, 0.95), 2),
    }


def main():
    ap = argparse.ArgumentParser(description="V2 E1 Alternating Head-to-Head Proxy Benchmark Harness")
    ap.add_argument("--arm", action="append", required=True, help="name=proxy_url (or name=direct), repeatable")
    ap.add_argument("--trials", type=int, default=12, help="TTFB trials per arm")
    ap.add_argument("--dl-trials", type=int, default=5, help="Download throughput trials per arm")
    ap.add_argument("--ttfb-url", default="https://www.gstatic.com/generate_204")
    ap.add_argument("--dl-url", default="https://speed.cloudflare.com/__down?bytes=2000000")
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--gap-ms", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20261226)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    try:
        args.ttfb_url = validate_http_url(args.ttfb_url)
        args.dl_url = validate_http_url(args.dl_url)
    except ValueError as exc:
        raise SystemExit(str(exc))

    arms: List[Tuple[str, str]] = []
    for raw in args.arm:
        if "=" not in raw:
            raise SystemExit(f"invalid --arm {raw!r}: expected name=proxy_url")
        name, proxy = raw.split("=", 1)
        try:
            proxy = validate_proxy(proxy)
        except ValueError as exc:
            raise SystemExit(str(exc))
        arms.append((name.strip(), proxy))

    rng = random.Random(args.seed)
    ttfb_results: Dict[str, List[Dict[str, Any]]] = {n: [] for n, _ in arms}
    dl_results: Dict[str, List[Dict[str, Any]]] = {n: [] for n, _ in arms}

    # Shuffled block-interleaved TTFB trials
    for _ in range(args.trials):
        order = list(arms)
        rng.shuffle(order)
        for name, proxy in order:
            ttfb_results[name].append(run_curl_probe(proxy, args.ttfb_url, args.timeout))
            time.sleep(args.gap_ms / 1000.0)

    # Shuffled block-interleaved download throughput trials
    for _ in range(args.dl_trials):
        order = list(arms)
        rng.shuffle(order)
        for name, proxy in order:
            dl_results[name].append(run_curl_probe(proxy, args.dl_url, max(args.timeout, 20.0)))
            time.sleep(args.gap_ms / 1000.0)

    summary = {name: summarize_arm(ttfb_results[name], dl_results[name]) for name, _ in arms}
    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "ttfb_url": args.ttfb_url,
        "dl_url": args.dl_url,
        "seed": args.seed,
        "summary": summary,
    }
    print(json.dumps(report, indent=2))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
