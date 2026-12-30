"""
CircumVolve-Style LLM-Guided Evolutionary DPI Evasion Synthesizer (ACM CCS 2026)
for Aether-Helix v8.1 (tools/dpi_adversary/circumvolve.py).

Inspired by Zohaib, Sippe, Sheffey, Wu, Wustrow & Houmansadr (ACM CCS 2026):
  - Frames censorship evasion discovery as LLM-guided mutation inside an
    evolutionary optimization loop backed by a multi-detector adversarial DPI oracle.
  - Uses DeepSeek API (OpenAI-compatible endpoint) via environment variable
    DEEPSEEK_API_KEY (NEVER hardcoded, NEVER logged, NEVER written to disk).
  - Gracefully falls back to deterministic local evolutionary mutations when
    DEEPSEEK_API_KEY is unset or offline.

Adversarial DPI Oracle (4 independent hostile detectors):
  1. Stateful TSPU ClientHello Inspector (blocks unsplit SNI, <24B micro-splits,
     and 2-segment PQ ClientHello signatures).
  2. Early-Stage ML-DPI Detector (NetGuise arXiv:2610.27456 threat model:
     evaluates first-16 record size Wasserstein distance vs Chrome H2 donor).
  3. Local-Order 1D-CNN Proxy (arXiv:2611.19864: detects monotone directional
     bursts & low 2-gram directional entropy H2).
  4. NetLexicon Behavioral Tokenizer (arXiv:2609.37672: Jensen-Shannon
     divergence over discrete (dir, size_bin, iat_bin) behavioral words).
"""

import argparse
import atexit
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEEPSEEK_ENDPOINT = "https://api.deepseek.com/v1/chat/completions"

# Empirical real Chrome 133 HTTP/2 post-TLS donor distribution (size_bin 0..7, dir +1/-1, iat_bin 0..4)
DONOR_EARLY_SIZES = [87, 257, 26, 312, 198, 410, 62, 1280, 1420, 94, 520, 1180, 340, 860, 210, 1340]
DONOR_H2_TARGET_BITS = 1.72  # Real interleaved HTTP/2 directional bigram entropy


@dataclass
class EvasionGenome:
    name: str
    # Outer TLS / Reality ClientHello parameters
    desync_mode: str = "tlsrec_soft"  # "" (none) | "tlsrec_soft" | "tlsrec" | "tcp_oob"
    outer_pq: bool = False
    tlsrec_splits: List[int] = field(default_factory=lambda: [32, 84, 156])
    segment_delay_ms: float = 4.0
    # Morph NetGuise & Anti-Local-Order parameters
    netguise_early_frames: int = 16
    netguise_mtu_cap: int = 1380
    netguise_byte_budget: int = 1400
    local_order_run_thresh: int = 4
    micro_chaff_min_b: int = 56
    micro_chaff_max_b: int = 196
    # XHTTP HTTP/2 Native WF parameters
    h2wf_early_bursts: int = 10
    h2wf_min_chunk: int = 1400
    h2wf_max_chunk: int = 12288
    xpadding_min: int = 24
    xpadding_max: int = 96
    # UDP-Sidecar SW-RLNC parameters
    cps_warmup_pkts: int = 2
    swrlnc_window: int = 12
    crossover_loss_p: float = 0.035

    def clamp(self) -> "EvasionGenome":
        if self.desync_mode not in ("", "tlsrec_soft", "tlsrec", "tcp_oob"):
            self.desync_mode = "tlsrec_soft"
        self.outer_pq = bool(self.outer_pq)
        splits = sorted(set(max(12, min(480, int(x))) for x in (self.tlsrec_splits or [32, 88, 160])))
        if len(splits) > 6:
            splits = splits[:6]
        self.tlsrec_splits = splits
        self.segment_delay_ms = round(max(0.0, min(25.0, float(self.segment_delay_ms))), 2)
        self.netguise_early_frames = max(4, min(32, int(self.netguise_early_frames)))
        self.netguise_mtu_cap = max(900, min(1440, int(self.netguise_mtu_cap)))
        self.netguise_byte_budget = max(256, min(4096, int(self.netguise_byte_budget)))
        self.local_order_run_thresh = max(2, min(8, int(self.local_order_run_thresh)))
        self.micro_chaff_min_b = max(32, min(180, int(self.micro_chaff_min_b)))
        self.micro_chaff_max_b = max(self.micro_chaff_min_b + 16, min(380, int(self.micro_chaff_max_b)))
        self.h2wf_early_bursts = max(2, min(24, int(self.h2wf_early_bursts)))
        self.h2wf_min_chunk = max(800, min(6000, int(self.h2wf_min_chunk)))
        self.h2wf_max_chunk = max(self.h2wf_min_chunk + 1024, min(32768, int(self.h2wf_max_chunk)))
        self.xpadding_min = max(8, min(64, int(self.xpadding_min)))
        self.xpadding_max = max(self.xpadding_min + 16, min(192, int(self.xpadding_max)))
        self.cps_warmup_pkts = max(0, min(5, int(self.cps_warmup_pkts)))
        self.swrlnc_window = max(6, min(24, int(self.swrlnc_window)))
        self.crossover_loss_p = round(max(0.01, min(0.10, float(self.crossover_loss_p))), 4)
        return self


def _size_bin(sz: int) -> int:
    edges = [64, 160, 320, 640, 1024, 1400, 4096]
    for i, e in enumerate(edges):
        if sz <= e:
            return i
    return len(edges)


def _iat_bin(ms: float) -> int:
    edges = [1.0, 5.0, 15.0, 40.0]
    for i, e in enumerate(edges):
        if ms <= e:
            return i
    return len(edges)


def _js_divergence_bits(p: Dict[Any, float], q: Dict[Any, float]) -> float:
    keys = set(p.keys()) | set(q.keys())
    if not keys:
        return 0.0
    m = {k: 0.5 * (p.get(k, 0.0) + q.get(k, 0.0)) for k in keys}
    kl_pm = sum(v * math.log2(v / m[k]) for k, v in p.items() if v > 0 and m[k] > 0)
    kl_qm = sum(v * math.log2(v / m[k]) for k, v in q.items() if v > 0 and m[k] > 0)
    return 0.5 * (kl_pm + kl_qm)


_CENSOREMU_TMPDIR: Optional[tempfile.TemporaryDirectory] = None
_CENSOREMU_BIN: Optional[Path] = None
_CENSOREMU_CACHE: Dict[Tuple[str, bool], Dict[str, Any]] = {}


def _cleanup_censoremu_tmpdir() -> None:
    global _CENSOREMU_TMPDIR, _CENSOREMU_BIN
    tmpdir = _CENSOREMU_TMPDIR
    _CENSOREMU_TMPDIR = None
    _CENSOREMU_BIN = None
    if tmpdir is not None:
        try:
            tmpdir.cleanup()
        except OSError:
            pass


atexit.register(_cleanup_censoremu_tmpdir)


def _ensure_censoremu_binary() -> Optional[Path]:
    """Builds tools/censoremu_eval once into a private 0700 temp dir cleaned on exit (R9, OP-10)."""
    global _CENSOREMU_TMPDIR, _CENSOREMU_BIN
    if _CENSOREMU_BIN is not None and _CENSOREMU_BIN.exists():
        return _CENSOREMU_BIN
    if shutil.which("go") is None:
        return None
    repo_root = Path(__file__).resolve().parents[2]
    if not (repo_root / "tools" / "censoremu_eval" / "main.go").exists():
        return None
    _cleanup_censoremu_tmpdir()
    tmpdir = tempfile.TemporaryDirectory(prefix="aether_censoremu_")
    suffix = ".exe" if os.name == "nt" else ""
    out_bin = Path(tmpdir.name) / f"aether_censoremu_eval{suffix}"
    proc = subprocess.run(
        ["go", "build", "-o", str(out_bin), "./tools/censoremu_eval"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=90,
    )
    if proc.returncode != 0 or not out_bin.exists():
        tmpdir.cleanup()
        return None
    _CENSOREMU_TMPDIR = tmpdir
    _CENSOREMU_BIN = out_bin
    return _CENSOREMU_BIN


def query_censoremu_oracle(desync_mode: str, outer_pq: bool) -> Optional[Dict[str, Any]]:
    """Executes the real Go pkg/aether/censoremu loopback oracle (strictly 127.0.0.1)."""
    key = (desync_mode, bool(outer_pq))
    if key in _CENSOREMU_CACHE:
        return _CENSOREMU_CACHE[key]
    bin_path = _ensure_censoremu_binary()
    if bin_path is None:
        return None
    cmd = [str(bin_path), f"-desync={desync_mode}", "-timeout-ms=350"]
    if outer_pq:
        cmd.append("-outer-pq")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return None
    data = json.loads(proc.stdout)
    _CENSOREMU_CACHE[key] = data
    return data


def evaluate_genome(g: EvasionGenome, seed: int = 2026, oracle: str = "censoremu") -> Dict[str, Any]:
    """Evaluates a candidate Helix EvasionGenome against real Go censoremu (R9) or explicit mock oracle."""
    g.clamp()
    rng = random.Random(seed)
    diagnostics: List[str] = []

    oracle_used = "mock"
    censoremu_res: Optional[Dict[str, Any]] = None
    if oracle == "censoremu":
        censoremu_res = query_censoremu_oracle(g.desync_mode, g.outer_pq)

    if censoremu_res is not None:
        oracle_used = censoremu_res.get("oracle", "censoremu-v1")
        tspu_score = float(censoremu_res["pass_rate"])
        for sc in censoremu_res.get("scenarios", []):
            if not sc.get("passed"):
                diagnostics.append(f"censoremu[{sc['name']}]: FAILED ({sc.get('error', 'blocked')})")
    else:
        # Fallback analytical mock (only when --oracle mock or Go toolchain unavailable)
        tspu_score = 1.0
        if len(g.tlsrec_splits) < 2:
            tspu_score -= 0.65
            diagnostics.append("TSPU(mock): single-segment or 2-segment ClientHello triggers blackhole")
        elif len(g.tlsrec_splits) == 2:
            tspu_score -= 0.35
            diagnostics.append("TSPU(mock): exact 2-segment ClientHello matches drop heuristic")
        prev = 0
        min_seg = 9999
        splits_sni = False
        for off in g.tlsrec_splits:
            seg = off - prev
            min_seg = min(min_seg, seg)
            if 105 <= off <= 175:
                splits_sni = True
            prev = off
        if min_seg < 24:
            tspu_score -= 0.45
            diagnostics.append(f"TSPU(mock): micro-fragment {min_seg}B < 24B flagged")
        if not splits_sni:
            tspu_score -= 0.30
            diagnostics.append("TSPU(mock): no split inside SNI window [105..175]B")
        tspu_score = max(0.0, min(1.0, tspu_score))

    # 2. Simulate 40 flows of early-window traffic to score NetGuise + LocalOrder + NetLexicon!
    raw_app_sizes = [120, 290, 480, 620, 310, 1450, 900, 1450, 1450, 210, 1450, 1450, 380, 740, 180, 1450]
    helix_lex: Dict[Tuple[int, int, int], int] = {}
    donor_lex: Dict[Tuple[int, int, int], int] = {}
    w1_errors: List[float] = []
    h2_entropies: List[float] = []
    total_payload = 0
    total_extra = 0

    for _ in range(30):
        budget_rem = g.netguise_byte_budget
        dirs: List[int] = []
        run = 0
        for i in range(16):
            target = DONOR_EARLY_SIZES[i]
            base = raw_app_sizes[i]
            total_payload += base
            out_sz = base
            if i < g.netguise_early_frames:
                capped = min(base, g.netguise_mtu_cap)
                if target > capped and budget_rem > 0:
                    add = min(target - capped, g.netguise_mtu_cap - capped, budget_rem)
                    add = max(0, add)
                    out_sz = capped + add
                    budget_rem -= add
                    total_extra += add
                else:
                    out_sz = capped
            w1_errors.append(abs(out_sz - target))

            # Directional sequence (simulate monotone burst broken by anti-local-order micro-chaff)
            d_helix = 1 if i % 5 != 4 else -1
            dirs.append(d_helix)
            run = run + 1 if (len(dirs) == 1 or dirs[-1] == dirs[-2]) else 1
            iat_h = rng.uniform(0.5, 18.0) if i > 0 else 0.5
            tok_h = (d_helix, _size_bin(out_sz), _iat_bin(iat_h))
            helix_lex[tok_h] = helix_lex.get(tok_h, 0) + 1

            if run >= g.local_order_run_thresh:
                chaff = rng.randint(g.micro_chaff_min_b, g.micro_chaff_max_b)
                total_extra += chaff
                dirs.append(-d_helix)  # bidirectional micro-chaff / interleave
                run = 0
                tok_c = (-d_helix, _size_bin(chaff), _iat_bin(rng.uniform(1.0, 9.0)))
                helix_lex[tok_c] = helix_lex.get(tok_c, 0) + 1

            # Real Chrome H2 donor reference token
            d_don = 1 if (i in (0, 1, 2, 5, 9, 12, 14)) else -1
            iat_d = rng.uniform(0.5, 22.0)
            tok_d = (d_don, _size_bin(target), _iat_bin(iat_d))
            donor_lex[tok_d] = donor_lex.get(tok_d, 0) + 1

        # Compute 2-gram directional entropy H2 (arXiv:2611.19864)
        bins = [0, 0, 0, 0]
        for j in range(1, len(dirs)):
            idx = (2 if dirs[j - 1] < 0 else 0) | (1 if dirs[j] < 0 else 0)
            bins[idx] += 1
        pairs = max(1, sum(bins))
        h2 = -sum((c / pairs) * math.log2(c / pairs) for c in bins if c > 0)
        h2_entropies.append(h2)

    mean_w1 = sum(w1_errors) / max(1, len(w1_errors))
    early_ml_score = max(0.0, min(1.0, 1.0 - mean_w1 / 650.0))
    if early_ml_score < 0.72:
        diagnostics.append(f"EarlyML(NetGuise): mean early record W1 distance {mean_w1:.0f}B too high (tune netguise_early_frames/mtu_cap/byte_budget)")

    mean_h2 = sum(h2_entropies) / max(1, len(h2_entropies))
    local_order_score = max(0.0, min(1.0, mean_h2 / DONOR_H2_TARGET_BITS))
    if local_order_score < 0.82:
        diagnostics.append(f"LocalOrder(1D-CNN): directional bigram entropy H2={mean_h2:.2f}b < 1.40b (lower local_order_run_thresh)")

    # 4. NetLexicon JS divergence over discrete behavioral words (arXiv:2609.37672)
    h_tot = max(1, sum(helix_lex.values()))
    d_tot = max(1, sum(donor_lex.values()))
    p_h = {k: v / h_tot for k, v in helix_lex.items()}
    p_d = {k: v / d_tot for k, v in donor_lex.items()}
    js_bits = _js_divergence_bits(p_h, p_d)
    netlexicon_score = max(0.0, min(1.0, 1.0 - js_bits))
    if netlexicon_score < 0.78:
        diagnostics.append(f"NetLexicon: discrete behavioral JS divergence={js_bits:.3f}b too high (align micro_chaff & early window)")

    # XHTTP H2WF & UDP-Sidecar quality bonus
    h2wf_score = 1.0 if (6 <= g.h2wf_early_bursts <= 14 and 1200 <= g.h2wf_min_chunk <= 2400 and g.h2wf_max_chunk <= 16384 and g.xpadding_max - g.xpadding_min >= 48) else 0.78
    if h2wf_score < 0.9:
        diagnostics.append("H2WF: tune h2wf_early_bursts (6..14), min/max chunk, and xpadding variance >=48B")

    udp_score = 1.0 if (1 <= g.cps_warmup_pkts <= 3 and 8 <= g.swrlnc_window <= 16 and 0.025 <= g.crossover_loss_p <= 0.05) else 0.80

    # Bandwidth & latency penalties
    bwo = total_extra / max(1, total_payload)
    bwo_penalty = max(0.0, (bwo - 0.14) * 2.5)
    lat_penalty = (len(g.tlsrec_splits) * g.segment_delay_ms) / 120.0
    if bwo > 0.15:
        diagnostics.append(f"Overhead: early BWO={bwo*100:.1f}% exceeds 15% Balanced cap")

    fitness = (
        0.30 * tspu_score
        + 0.22 * early_ml_score
        + 0.20 * local_order_score
        + 0.14 * netlexicon_score
        + 0.08 * h2wf_score
        + 0.06 * udp_score
        - bwo_penalty
        - lat_penalty
    )
    return {
        "oracle": oracle_used,
        "fitness": round(fitness, 4),
        "tspu_score": round(tspu_score, 4),
        "censoremu": censoremu_res,
        "early_ml_score": round(early_ml_score, 4),
        "local_order_score": round(local_order_score, 4),
        "netlexicon_score": round(netlexicon_score, 4),
        "netlexicon_js_bits": round(js_bits, 4),
        "h2_entropy_bits": round(mean_h2, 4),
        "early_w1_bytes": round(mean_w1, 1),
        "bwo_frac": round(bwo, 4),
        "diagnostics": diagnostics,
    }


def propose_mutations_deepseek(
    api_key: str,
    model: str,
    top_population: List[Tuple[EvasionGenome, Dict[str, Any]]],
    generation: int,
    n_children: int = 4,
) -> Optional[List[EvasionGenome]]:
    """Calls DeepSeek API (OpenAI-compatible chat completions) to synthesize mutated evasion genomes."""
    summary = []
    for g, res in top_population[:3]:
        summary.append({"genome": asdict(g), "metrics": res})

    system_prompt = (
        "You are CircumVolve (ACM CCS 2026), an evolutionary censorship-evasion strategy optimizer "
        "for the Aether-Helix v8.1 TLS/HTTP2/UDP protocol. Output ONLY a valid JSON array of "
        f"{n_children} improved candidate genome objects with exact keys matching the input genome schema. "
        "Fix every issue listed in `diagnostics`, keep early BWO <= 0.14, keep tlsrec_splits >= 3 non-micro "
        "(>=24B each) with one split inside [105..175]B, maximize H2 directional entropy, and minimize "
        "NetLexicon JS divergence and early W1 distance. No markdown fences or prose."
    )
    user_prompt = json.dumps(
        {"generation": generation, "top_candidates": summary, "request": f"Synthesize {n_children} diverse improved offspring genomes."},
        ensure_ascii=False,
    )

    body = json.dumps(
        {
            "model": model,
            "temperature": 0.65,
            "max_tokens": 1200,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        DEEPSEEK_ENDPOINT,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=35) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = raw["choices"][0]["message"]["content"].strip()
        # Strip accidental markdown fences if any
        m = re.search(r"\[[\s\S]*\]", content)
        if not m:
            return None
        items = json.loads(m.group(0))
        if not isinstance(items, list):
            return None
        valid_fields = set(asdict(EvasionGenome(name="x")).keys())
        out: List[EvasionGenome] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            filtered = {k: v for k, v in item.items() if k in valid_fields}
            filtered.setdefault("name", f"deepseek-gen{generation}-{idx+1}")
            try:
                out.append(EvasionGenome(**filtered).clamp())
            except Exception:
                continue
        return out if out else None
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"[CircumVolve] DeepSeek call fallback (gen={generation}): {type(exc).__name__}", file=sys.stderr)
        return None


def local_mutate(parent: EvasionGenome, rng: random.Random, label: str) -> EvasionGenome:
    d = asdict(parent)
    d["name"] = label
    if rng.random() < 0.5:
        d["desync_mode"] = rng.choice(["", "tlsrec_soft", "tlsrec", "tcp_oob"])
    if rng.random() < 0.3:
        d["outer_pq"] = not bool(d.get("outer_pq", False))
    # Mutate 2-3 random dimensions
    if rng.random() < 0.6:
        splits = list(d["tlsrec_splits"])
        if len(splits) < 3:
            splits = [36, 92, 148]
        else:
            idx = rng.randrange(len(splits))
            splits[idx] = max(24, splits[idx] + rng.randint(-18, 18))
        d["tlsrec_splits"] = splits
    if rng.random() < 0.5:
        d["segment_delay_ms"] = max(1.0, d["segment_delay_ms"] + rng.uniform(-2.0, 2.0))
    if rng.random() < 0.5:
        d["netguise_byte_budget"] = d["netguise_byte_budget"] + rng.randint(-300, 450)
    if rng.random() < 0.5:
        d["local_order_run_thresh"] = d["local_order_run_thresh"] + rng.choice([-1, 0, 1])
    if rng.random() < 0.5:
        d["micro_chaff_max_b"] = d["micro_chaff_max_b"] + rng.randint(-24, 32)
    if rng.random() < 0.4:
        d["h2wf_early_bursts"] = d["h2wf_early_bursts"] + rng.choice([-2, 0, 2])
    return EvasionGenome(**d).clamp()


def run_evolution(generations: int, model: str, out_path: Path, use_llm: bool, oracle: str = "censoremu") -> Dict[str, Any]:
    api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip() if use_llm else ""
    rng = random.Random(202612)

    # Deliberately imperfect initial seed population so evolution must discover real fixes!
    population: List[EvasionGenome] = [
        EvasionGenome(
            name="seed-naive-pq",
            desync_mode="",
            outer_pq=True,
            tlsrec_splits=[16, 190],
            segment_delay_ms=0.0,
            netguise_early_frames=8,
            netguise_byte_budget=600,
            local_order_run_thresh=6,
            h2wf_early_bursts=3,
        ).clamp(),
        EvasionGenome(
            name="seed-oob-classic",
            desync_mode="tcp_oob",
            outer_pq=False,
            tlsrec_splits=[40, 130, 210],
            segment_delay_ms=4.0,
            netguise_early_frames=14,
            netguise_byte_budget=1400,
            local_order_run_thresh=4,
        ).clamp(),
        EvasionGenome(
            name="seed-classic-plain",
            desync_mode="",
            outer_pq=False,
            tlsrec_splits=[32, 84, 148],
            segment_delay_ms=5.0,
            netguise_early_frames=12,
            netguise_byte_budget=1100,
            local_order_run_thresh=5,
        ).clamp(),
    ]

    llm_calls = 0
    llm_accepted = 0
    history: List[Dict[str, Any]] = []

    for gen in range(1, generations + 1):
        scored = [(g, evaluate_genome(g, seed=2026 + gen, oracle=oracle)) for g in population]
        scored.sort(key=lambda pair: pair[1]["fitness"], reverse=True)
        best_g, best_m = scored[0]
        history.append({"generation": gen, "best_name": best_g.name, "fitness": best_m["fitness"], "metrics": best_m})
        print(
            f"[Gen {gen}/{generations} oracle={best_m['oracle']}] best={best_g.name} "
            f"(desync={best_g.desync_mode or 'none'}, pq={best_g.outer_pq}) fitness={best_m['fitness']:.4f} "
            f"(CensorEmu={best_m['tspu_score']:.2f}, EarlyML={best_m['early_ml_score']:.2f}, "
            f"LocalOrd={best_m['local_order_score']:.2f}, BWO={best_m['bwo_frac']*100:.1f}%)"
        )

        if gen == generations:
            break

        next_pop: List[EvasionGenome] = [scored[0][0], scored[1][0]]
        if api_key:
            llm_calls += 1
            offspring = propose_mutations_deepseek(api_key, model, scored, gen, n_children=4)
            if offspring:
                llm_accepted += len(offspring)
                next_pop.extend(offspring)
        while len(next_pop) < 6:
            parent = scored[len(next_pop) % 2][0]
            next_pop.append(local_mutate(parent, rng, f"local-gen{gen}-{len(next_pop)}"))
        population = next_pop

    final_scored = [(g, evaluate_genome(g, seed=202699, oracle=oracle)) for g in population]
    final_scored.sort(key=lambda pair: pair[1]["fitness"], reverse=True)
    winner_g, winner_m = final_scored[0]

    artifact = {
        "protocol": "Aether-Helix v8.3",
        "engine": "CircumVolve (R9 real censoremu oracle)",
        "oracle": winner_m["oracle"],
        "llm_provider": "deepseek" if (api_key and llm_accepted > 0) else "local-evolution",
        "llm_model": model if (api_key and llm_accepted > 0) else "deterministic-mutator",
        "llm_calls": llm_calls,
        "llm_offspring_synthesized": llm_accepted,
        "generations": generations,
        "best_policy": asdict(winner_g),
        "best_metrics": winner_m,
        "history": history,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(artifact, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[CircumVolve] Saved optimal Helix v8.3 evasion policy -> {out_path}")
    return artifact


def main():
    ap = argparse.ArgumentParser(description="CircumVolve DPI Evasion Lab for Aether-Helix v8.3 (R9)")
    ap.add_argument("--generations", type=int, default=4)
    ap.add_argument("--model", default="deepseek-chat")
    ap.add_argument("--oracle", choices=["censoremu", "mock"], default="censoremu", help="DPI oracle backend (default: real Go censoremu loopback oracle)")
    ap.add_argument("--out", default="tools/dpi_adversary/circumvolve_best_policy.json")
    ap.add_argument("--offline", action="store_true", help="Disable LLM API calls and use local mutator only")
    args = ap.parse_args()
    run_evolution(args.generations, args.model, Path(args.out), use_llm=not args.offline, oracle=args.oracle)


if __name__ == "__main__":
    main()
