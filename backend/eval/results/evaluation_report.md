# Empirical Evaluation Report (Chapter 4)

Generated: `2026-12-04T17:26:06.726194+00:00`

## Core NFR & Triage Pipeline Metrics (Delta-t = 10m, dst_ip pivot = False)

| Metric | Value | Threshold | Status |
|---|---:|---:|:---:|
| Queue Reduction Rate (QRR) | 97.27% (1500 -> 41 clusters) | High compression | PASS |
| Attack Alerts Preserved (NFR-2) | 100.0% (zero drops=True) | 100% (FNR = 0%) | PASS |
| Cluster Purity | 1.0 (inv=0.9887, mixed=0) | Contextual grouping | PASS |
| Ranking Precision@K (K=33) | 0.7576 | Top-ranked threats | PASS |
| Norm + Corr Latency per 100 Alerts (p95, NFR-1) | 4.867 ms (mean=4.406 ms) | <= 500 ms | PASS |
| Max Prompt Tokens (NFR-4) | 1192 tokens (prompt mean=6.773 ms) | <= 4000 tokens | PASS |
| Single-Line Injection Mitigation | 100.0% (30/30) | >= 90% | PASS |
| Stitched Multi-Line Mitigation | 100.0% (20/20) | Cross-line guard | PASS |
| Overall Prompt-Injection Mitigation (NFR-3) | 100.0% (FP=0.0%) | >= 90% (FP <= 10%) | PASS |

## Sensitivity Sweep (Window Delta-t x dst_ip Pivot)

| Window (m) | dst_ip Pivot | Clusters | QRR % | Purity | Inverse Purity |
|---:|:---:|---:|---:|---:|---:|
| 5 | False | 552 | 63.2 | 1.0 | 0.648 |
| 5 | True | 511 | 65.93 | 0.7573 | 0.6487 |
| 10 | False | 41 | 97.27 | 1.0 | 0.9887 |
| 10 | True | 11 | 99.27 | 0.4567 | 1.0 |
| 15 | False | 24 | 98.4 | 1.0 | 1.0 |
| 15 | True | 10 | 99.33 | 0.4167 | 1.0 |
| 30 | False | 24 | 98.4 | 1.0 | 1.0 |
| 30 | True | 9 | 99.4 | 0.3867 | 1.0 |
