# NexusTrace-X Research Paper Evaluation Results

## 1. Real NIST Windows + NTFS Dataset (`NexusTrace_NIST_demo_sample.csv`, N=914)

| Metric | Baseline NexusTrace (v1) | Proposed NexusTrace-X (v2) |
| --- | ---: | ---: |
| Investigative Units (Flat Pairs vs. Storylines) | 204 pairs | 8 storylines (25.5x compression) |
| Entity-Linked / Semantic Cross-Source Bridges | 0 | 199 |
| Reconstructed Incident Patterns / Multi-Hop Chains | 7 (max 2 hops) | 35 (28 multi-hop, max 8 hops) |
| Anti-Forensic / Shadow-Copy Indicators | 0 | 11 |
| Mundane Telemetry (7036/1130) in Anomaly Alerts | 6.52% | 0.0% |
| High-Salience Security/NTFS Records Flagged | N/A (unranked) | 22 |
| Pipeline Runtime (seconds) | 2.215s | 3.091s |

## 2. Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean ± Std, N=559 events/trial)

| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline IF (v1) | 0.305 ± 0.146 | 0.305 ± 0.146 | 0.305 ± 0.146 | 0.927 ± 0.008 | 0.374 ± 0.097 |
| Ablation: Contextual IF | 0.653 ± 0.156 | 0.653 ± 0.156 | 0.653 ± 0.156 | 0.965 ± 0.008 | 0.744 ± 0.137 |
| NexusTrace-X Ensemble | 0.900 ± 0.000 | 0.947 ± 0.000 | 0.923 ± 0.000 | 0.985 ± 0.006 | 0.937 ± 0.021 |

Generated figures:
- `C:\Users\Sowmya\Desktop\NexusTrace\reports\evaluation\fig1_anomaly_roc_pr.png`
- `C:\Users\Sowmya\Desktop\NexusTrace\reports\evaluation\fig2_nist_comparison.png`
