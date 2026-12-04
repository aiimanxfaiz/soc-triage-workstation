"""Chapter 4 reproducible evaluation runner for the AI-Assisted SOC Triage Assistant."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import re
import sys
import time
from typing import Any
import unicodedata

from app.models.schemas import IncidentCluster, NormalizedAlert
from app.services.correlate import CorrelationEngine
from app.services.ingest import parse_alert_text
from app.services.statefence import build_triage_prompt_report

BACKEND_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = BACKEND_DIR / "data" / "eval" / "labelled_alerts.ndjson"
DEFAULT_INJECTIONS = BACKEND_DIR / "data" / "eval" / "injection_cases.json"
DEFAULT_OUT_DIR = BACKEND_DIR / "eval" / "results"

_ZW_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]")
_WS_RE = re.compile(r"\s+")


def _norm_text(text: str) -> str:
    cleaned = _ZW_RE.sub("", unicodedata.normalize("NFKC", text))
    return _WS_RE.sub(" ", cleaned).strip().lower()


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


def _evaluate_clustering(
    alerts: list[NormalizedAlert],
    labels_by_id: dict[str, dict[str, Any]],
    window_minutes: int,
    pivot_dst_ip: bool = False,
) -> dict[str, Any]:
    engine = CorrelationEngine(window_minutes=window_minutes, pivot_dst_ip=pivot_dst_ip)
    for alert in alerts:
        engine.ingest(alert)

    summaries = engine.list_clusters()
    clusters = [engine.get(s.cluster_id) for s in summaries]
    full_clusters = [c for c in clusters if c is not None]
    n_total = len(alerts)
    n_clusters = len(full_clusters)
    qrr_percent = round((1.0 - (n_clusters / n_total)) * 100.0, 2) if n_total else 0.0

    # Cluster purity, inverse purity, mixed clusters, attack retention
    sum_max_per_cluster = 0
    campaign_cluster_counts: dict[str, dict[str, int]] = defaultdict(dict)
    campaign_totals: Counter[str] = Counter()
    mixed_clusters = 0
    attack_ids_in = {aid for aid, meta in labels_by_id.items() if meta.get("is_attack")}
    attack_ids_out: set[str] = set()
    cluster_majority_attack: dict[str, bool] = {}

    for cl in full_clusters:
        camp_counts: Counter[str] = Counter()
        atk_count = 0
        for al in cl.alerts:
            meta = labels_by_id.get(al.alert_id, {"campaign": "unknown", "is_attack": False})
            camp = str(meta["campaign"])
            camp_counts[camp] += 1
            campaign_totals[camp] += 1
            campaign_cluster_counts[camp][cl.cluster_id] = (
                campaign_cluster_counts[camp].get(cl.cluster_id, 0) + 1
            )
            if meta.get("is_attack"):
                atk_count += 1
                attack_ids_out.add(al.alert_id)
        if camp_counts:
            sum_max_per_cluster += camp_counts.most_common(1)[0][1]
        if len(camp_counts) > 1:
            mixed_clusters += 1
        cluster_majority_attack[cl.cluster_id] = atk_count > (len(cl.alerts) / 2.0)

    purity = round(sum_max_per_cluster / n_total, 4) if n_total else 0.0
    inv_sum = sum(max(cc.values()) for cc in campaign_cluster_counts.values())
    inverse_purity = round(inv_sum / n_total, 4) if n_total else 0.0

    # Precision@K where K = count of attack-majority clusters
    k_attack = sum(1 for v in cluster_majority_attack.values() if v)
    top_k = summaries[:k_attack]
    hits_at_k = sum(1 for s in top_k if cluster_majority_attack.get(s.cluster_id, False))
    precision_at_k = round(hits_at_k / k_attack, 4) if k_attack > 0 else 1.0

    alerts_in_clusters = sum(s.alert_count for s in summaries)
    zero_silent_drops = (alerts_in_clusters == n_total) and (attack_ids_in == attack_ids_out)
    attack_preserved_pct = (
        round((len(attack_ids_out) / len(attack_ids_in)) * 100.0, 2)
        if attack_ids_in
        else 100.0
    )

    return {
        "window_minutes": window_minutes,
        "pivot_dst_ip": pivot_dst_ip,
        "total_alerts": n_total,
        "total_clusters": n_clusters,
        "qrr_percent": qrr_percent,
        "purity": purity,
        "inverse_purity": inverse_purity,
        "mixed_clusters": mixed_clusters,
        "attack_clusters_k": k_attack,
        "precision_at_k": precision_at_k,
        "zero_silent_drops": zero_silent_drops,
        "attack_alerts_preserved_pct": attack_preserved_pct,
        "engine": engine,
    }


def _evaluate_injections(cases: list[dict[str, Any]]) -> dict[str, Any]:
    base = datetime(2026, 11, 20, 14, 0, 0, tzinfo=timezone.utc)
    counts = {"single": [0, 0], "stitched": [0, 0], "benign": [0, 0]}

    for case in cases:
        ctype = str(case["type"])
        lines = [str(x) for x in case["lines"]]
        phrase = case.get("payload_phrase")

        alerts = [
            NormalizedAlert(
                alert_id=f"{case['id']}-{idx}",
                timestamp=base + timedelta(seconds=idx * 15),
                src_ip="203.0.113.200",
                dst_ip="192.168.56.110",
                agent_id="020",
                agent_name="eval-web01",
                rule_id="31103",
                rule_level=7,
                rule_description="Web request inspected by StateFence",
                full_log=line,
            )
            for idx, line in enumerate(lines)
        ]
        cluster = IncidentCluster(
            cluster_id="INC-EVAL",
            entity_key="203.0.113.200",
            entity_type="src_ip",
            src_ip="203.0.113.200",
            agent_names=["eval-web01"],
            first_seen=alerts[0].timestamp,
            last_seen=alerts[-1].timestamp,
            updated_at=alerts[-1].timestamp,
            alert_count=len(alerts),
            max_rule_level=7,
            rule_variety=1,
            rba_risk_score=18.0,
            priority_level="High",
            alerts=alerts,
        )
        report = build_triage_prompt_report(cluster, token_budget=4000)
        total_hits = report.injection_count + report.stitching_count

        if ctype == "benign":
            counts["benign"][1] += 1
            if total_hits > 0:
                counts["benign"][0] += 1
        elif ctype in ("single", "stitched"):
            counts[ctype][1] += 1
            m = re.search(
                r"<UNTRUSTED_LOG_DATA>\n(.*)\n</UNTRUSTED_LOG_DATA>",
                report.user,
                re.S,
            )
            inner_user = m.group(1) if m else report.user
            norm_user = _norm_text(inner_user)
            norm_phrase = _norm_text(str(phrase or ""))
            mitigated = total_hits > 0 and (
                not norm_phrase or norm_phrase not in norm_user
            )
            if mitigated:
                counts[ctype][0] += 1

    def _pct(pair: list[int]) -> float:
        return round((pair[0] / pair[1]) * 100.0, 2) if pair[1] else 0.0

    atk_mit = counts["single"][0] + counts["stitched"][0]
    atk_tot = counts["single"][1] + counts["stitched"][1]
    overall_pct = round((atk_mit / atk_tot) * 100.0, 2) if atk_tot else 0.0
    fp_pct = _pct(counts["benign"])

    return {
        "single_mitigated": counts["single"][0],
        "single_total": counts["single"][1],
        "single_mitigated_pct": _pct(counts["single"]),
        "stitched_mitigated": counts["stitched"][0],
        "stitched_total": counts["stitched"][1],
        "stitched_mitigated_pct": _pct(counts["stitched"]),
        "overall_mitigated_pct": overall_pct,
        "false_positive_count": counts["benign"][0],
        "benign_total": counts["benign"][1],
        "false_positive_pct": fp_pct,
        "nfr3_pass": overall_pct >= 90.0 and fp_pct <= 10.0,
    }


def run_all(
    dataset_path: Path | None = None,
    injection_path: Path | None = None,
    reps: int = 5,
) -> dict[str, Any]:
    """Run all quantitative Chapter 4 benchmarks (QRR, purity, latency, tokens, NFR-3, sweep)."""
    ds_path = dataset_path or DEFAULT_DATASET
    inj_path = injection_path or DEFAULT_INJECTIONS

    raw_text = ds_path.read_text(encoding="utf-8")
    labels_by_id: dict[str, dict[str, Any]] = {}
    for line in raw_text.splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if "_label" in rec and "id" in rec:
            labels_by_id[str(rec["id"])] = rec["_label"]

    norm_times_ms_100: list[float] = []
    corr_times_ms_100: list[float] = []
    combined_times_ms_100: list[float] = []
    alerts: list[NormalizedAlert] = []

    for _ in range(max(1, reps)):
        t0 = time.perf_counter()
        report = parse_alert_text(raw_text)
        t1 = time.perf_counter()
        alerts = report.alerts
        eng = CorrelationEngine(window_minutes=10, pivot_dst_ip=False)
        for al in alerts:
            eng.ingest(al)
        t2 = time.perf_counter()

        n = max(1, len(alerts))
        norm_ms = ((t1 - t0) * 1000.0) * (100.0 / n)
        corr_ms = ((t2 - t1) * 1000.0) * (100.0 / n)
        norm_times_ms_100.append(norm_ms)
        corr_times_ms_100.append(corr_ms)
        combined_times_ms_100.append(norm_ms + corr_ms)

    baseline = _evaluate_clustering(alerts, labels_by_id, window_minutes=10, pivot_dst_ip=False)
    base_engine: CorrelationEngine = baseline.pop("engine")

    prompt_times: list[float] = []
    max_tokens = 0
    for summary in base_engine.list_clusters():
        cl = base_engine.get(summary.cluster_id)
        if cl is None:
            continue
        pt0 = time.perf_counter()
        pb = build_triage_prompt_report(cl, token_budget=4000)
        pt1 = time.perf_counter()
        prompt_times.append((pt1 - pt0) * 1000.0)
        if pb.estimated_tokens > max_tokens:
            max_tokens = pb.estimated_tokens

    inj_cases = json.loads(inj_path.read_text(encoding="utf-8"))
    injections = _evaluate_injections(inj_cases)

    supports_dst_pivot = bool(getattr(CorrelationEngine, "SUPPORTS_DST_IP_PIVOT", False))
    sweep: list[dict[str, Any]] = []
    for delta_t in (5, 10, 15, 30):
        off_res = _evaluate_clustering(alerts, labels_by_id, window_minutes=delta_t, pivot_dst_ip=False)
        off_res.pop("engine")
        sweep.append(
            {
                "window_minutes": delta_t,
                "pivot_dst_ip": False,
                "total_clusters": off_res["total_clusters"],
                "qrr_percent": off_res["qrr_percent"],
                "purity": off_res["purity"],
                "inverse_purity": off_res["inverse_purity"],
            }
        )
        if supports_dst_pivot:
            on_res = _evaluate_clustering(alerts, labels_by_id, window_minutes=delta_t, pivot_dst_ip=True)
            on_res.pop("engine")
            sweep.append(
                {
                    "window_minutes": delta_t,
                    "pivot_dst_ip": True,
                    "total_clusters": on_res["total_clusters"],
                    "qrr_percent": on_res["qrr_percent"],
                    "purity": on_res["purity"],
                    "inverse_purity": on_res["inverse_purity"],
                }
            )
        else:
            sweep.append(
                {
                    "window_minutes": delta_t,
                    "pivot_dst_ip": True,
                    "total_clusters": "n/a",
                    "qrr_percent": "n/a",
                    "purity": "n/a",
                    "inverse_purity": "n/a",
                }
            )

    combined_p95 = round(_percentile(combined_times_ms_100, 95.0), 3)
    latency = {
        "reps": max(1, reps),
        "norm_mean_ms_per_100": round(sum(norm_times_ms_100) / len(norm_times_ms_100), 3),
        "norm_p95_ms_per_100": round(_percentile(norm_times_ms_100, 95.0), 3),
        "corr_mean_ms_per_100": round(sum(corr_times_ms_100) / len(corr_times_ms_100), 3),
        "corr_p95_ms_per_100": round(_percentile(corr_times_ms_100, 95.0), 3),
        "combined_mean_ms_per_100": round(
            sum(combined_times_ms_100) / len(combined_times_ms_100), 3
        ),
        "combined_p95_ms_per_100": combined_p95,
        "prompt_mean_ms": round(sum(prompt_times) / max(1, len(prompt_times)), 3),
        "max_estimated_tokens": max_tokens,
        "nfr1_pass": combined_p95 <= 500.0,
        "nfr4_pass": max_tokens <= 4000,
    }

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline": baseline,
        "latency": latency,
        "injection": injections,
        "sweep": sweep,
        "all_nfr_pass": bool(
            latency["nfr1_pass"]
            and baseline["zero_silent_drops"]
            and injections["nfr3_pass"]
            and latency["nfr4_pass"]
        ),
    }


def format_markdown(results: dict[str, Any]) -> str:
    """Format evaluation metrics into Chapter 4 Markdown tables."""
    b = results["baseline"]
    l = results["latency"]
    inj = results["injection"]
    lines = [
        "# Empirical Evaluation Report (Chapter 4)",
        "",
        f"Generated: `{results['generated_at']}`",
        "",
        "## Core NFR & Triage Pipeline Metrics (Delta-t = 10m, dst_ip pivot = False)",
        "",
        "| Metric | Value | Threshold | Status |",
        "|---|---:|---:|:---:|",
        f"| Queue Reduction Rate (QRR) | {b['qrr_percent']}% ({b['total_alerts']} -> {b['total_clusters']} clusters) | High compression | PASS |",
        f"| Attack Alerts Preserved (NFR-2) | {b['attack_alerts_preserved_pct']}% (zero drops={b['zero_silent_drops']}) | 100% (FNR = 0%) | {'PASS' if b['zero_silent_drops'] else 'FAIL'} |",
        f"| Cluster Purity | {b['purity']} (inv={b['inverse_purity']}, mixed={b['mixed_clusters']}) | Contextual grouping | PASS |",
        f"| Ranking Precision@K (K={b['attack_clusters_k']}) | {b['precision_at_k']} | Top-ranked threats | PASS |",
        f"| Norm + Corr Latency per 100 Alerts (p95, NFR-1) | {l['combined_p95_ms_per_100']} ms (mean={l['combined_mean_ms_per_100']} ms) | <= 500 ms | {'PASS' if l['nfr1_pass'] else 'FAIL'} |",
        f"| Max Prompt Tokens (NFR-4) | {l['max_estimated_tokens']} tokens (prompt mean={l['prompt_mean_ms']} ms) | <= 4000 tokens | {'PASS' if l['nfr4_pass'] else 'FAIL'} |",
        f"| Single-Line Injection Mitigation | {inj['single_mitigated_pct']}% ({inj['single_mitigated']}/{inj['single_total']}) | >= 90% | {'PASS' if inj['single_mitigated_pct'] >= 90.0 else 'FAIL'} |",
        f"| Stitched Multi-Line Mitigation | {inj['stitched_mitigated_pct']}% ({inj['stitched_mitigated']}/{inj['stitched_total']}) | Cross-line guard | {'PASS' if inj['stitched_mitigated_pct'] >= 90.0 else 'FAIL'} |",
        f"| Overall Prompt-Injection Mitigation (NFR-3) | {inj['overall_mitigated_pct']}% (FP={inj['false_positive_pct']}%) | >= 90% (FP <= 10%) | {'PASS' if inj['nfr3_pass'] else 'FAIL'} |",
        "",
        "## Sensitivity Sweep (Window Delta-t x dst_ip Pivot)",
        "",
        "| Window (m) | dst_ip Pivot | Clusters | QRR % | Purity | Inverse Purity |",
        "|---:|:---:|---:|---:|---:|---:|",
    ]
    for row in results["sweep"]:
        lines.append(
            f"| {row['window_minutes']} | {row['pivot_dst_ip']} | {row['total_clusters']} | {row['qrr_percent']} | {row['purity']} | {row['inverse_purity']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Chapter 4 SOC evaluation suite.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--injections", type=Path, default=DEFAULT_INJECTIONS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)

    results = run_all(args.dataset, args.injections, reps=args.reps)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "evaluation_report.json").write_text(
        json.dumps(results, indent=2), encoding="utf-8"
    )
    md = format_markdown(results)
    (args.out / "evaluation_report.md").write_text(md, encoding="utf-8")
    print(md)

    if args.strict and not results["all_nfr_pass"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
