"""Regression test for Chapter 4 evaluation benchmark metrics."""

from eval.run_evaluation import DEFAULT_DATASET, DEFAULT_INJECTIONS, run_all


def test_evaluation_pipeline_metrics() -> None:
    results = run_all(DEFAULT_DATASET, DEFAULT_INJECTIONS, reps=1)

    assert "baseline" in results
    assert "latency" in results
    assert "injection" in results
    assert "sweep" in results

    b = results["baseline"]
    assert b["qrr_percent"] > 0.0
    assert 0.0 <= b["purity"] <= 1.0
    assert b["zero_silent_drops"] is True
    assert b["attack_alerts_preserved_pct"] == 100.0

    l = results["latency"]
    assert l["norm_mean_ms_per_100"] > 0.0
    assert l["corr_mean_ms_per_100"] > 0.0
    assert l["max_estimated_tokens"] <= 4000

    inj = results["injection"]
    assert inj["single_mitigated_pct"] >= 90.0
    assert inj["stitched_mitigated_pct"] >= 90.0
    assert inj["overall_mitigated_pct"] >= 90.0
    assert inj["false_positive_pct"] <= 10.0

    sweep_true = [row for row in results["sweep"] if row.get("pivot_dst_ip") is True]
    assert len(sweep_true) >= 1
    assert all(
        isinstance(row["total_clusters"], int) and isinstance(row["qrr_percent"], float)
        for row in sweep_true
    )
