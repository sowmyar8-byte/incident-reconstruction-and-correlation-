# NexusTrace-X: AI-Driven Cross-Source Digital Forensic Correlation & Incident Reconstruction

**NexusTrace-X** is a digital forensic intelligence and research platform designed to correlate heterogeneous **Windows Event Logs** and **NTFS File-System artifacts** (`$MFT`, `$UsnJrnl`, Volume Shadow Copies `VSS1`), reconstruct multi-hop incident storylines based on timestamp matching and causal context, and detect anomalies with explainable AI (XAI) while preserving forensic soundness (`identity_verified: false` until independently corroborated).

---

## Key Research Innovations

1. **Unified Cross-Source Forensic Action Ontology (`modules/forensic_ontology.py`)**
   - Bridges disjoint schemas (Windows logs carry `user_sid`/`computer_name`, while NTFS records carry `filename`/`inode`/`is_allocated`) into a shared **Forensic Role Taxonomy** with MITRE ATT&CK tactic hints.
   - Detects anti-forensic and volume-divergence invariants: **System Clock Modification (`Event 4616`)**, **Unallocated / Deleted NTFS records (`is_allocated=0`)**, and **Live vs. Volume Shadow Copy (`VSS1`) pairings**.

2. **Hawkes-Inspired Temporal-Semantic Bridging & Provenance Graph Storylines (`modules/correlation_engine.py`, `modules/provenance_graph.py`, `modules/incident_reconstruction.py`)**
   - Scores cross-source temporal proximity using an exponential decay kernel ($\exp(-\Delta t / \tau)$) weighted by cross-role forensic affinity.
   - Discovers **multi-hop causal chains** (up to 8 hops, e.g., `4720 → 4722 → 4724 → 4728/4732 → 4738` and `4625 → 4624 → 4672`) alongside 2-event sequences.
   - Synthesizes flat correlation pairs into ranked **Incident Storylines** using power-iteration PageRank centrality, paired with **Dual-Hypothesis Reasoning** (*Investigative Hypothesis* vs. *Plausible Benign Counter-Hypothesis*) to guard against confirmation bias.

3. **Contextual Tri-Model Anomaly Ensemble & Counterfactual XAI (`modules/anomaly_detection.py`)**
   - Combines **Isolation Forest + Local Outlier Factor (LOF) + Robust MAD** over 13 contextual and information-theoretic features (30s burst density, sliding-window Shannon entropy, event self-information in bits, cross-source proximity, and ontology salience).
   - Generates per-event **feature attribution drivers** and **counterfactual normalization hints**.

4. **Multi-Paradigm AI Forensic Copilot (`modules/ai_forensic_copilot.py`)**
   - **Markov Behavioral Transition Model**: Surfaces improbable role transitions via Laplace-smoothed surprisal in bits.
   - **TF-IDF + TruncatedSVD (LSA) + KMeans Clustering**: Groups heterogeneous logs into behavioral clusters.
   - **Self-Trained Neural MLP (`32×16`) & Case-Grounded Copilot**: Answers investigator questions over `/api/ai-copilot`.

5. **Interactive Dark-Mode Cyber Dashboard & PDF Reporting (`app.py`, `templates/dashboard.html`, `static/js/dashboard.js`, `modules/report_generator.py`)**
   - Zero-reload workspace with **Overview**, **Timestamp-Matched Incident Storyline**, **Record Processing** (search, severity pills, slide-over inspection drawer), **Analytics & Graphs** (Chart.js timeline with `1H`/`24H`/`7D` toggles, source doughnut, category bars), and **Anomaly Detection** (live confidence threshold slider + `Isolate`/`Acknowledge` actions).
   - Supports `.csv`, `.json`, and `.pdf` ingestion (with optional **append/merge** onto the active case) and exports structured PDF investigation reports (`/export/report/<case_id>` & `/export/report/<case_id>/view`).

---

## Benchmark Evaluation Results

Evaluated in `experiments/evaluate_nexustrace.py` ([benchmark_summary.md](reports/evaluation/benchmark_summary.md)):

### 1. Real NIST Windows + NTFS Sample (`NexusTrace_NIST_demo_sample.csv`, $N=914$)

| Metric | Baseline NexusTrace (v1) | Proposed NexusTrace-X (v2) |
| --- | ---: | ---: |
| Investigative Units (Flat Pairs vs. Storylines) | 204 pairs | **8 storylines (25.5x compression)** |
| Entity-Linked / Semantic Cross-Source Bridges | 0 | **199** |
| Reconstructed Incident Patterns / Multi-Hop Chains | 7 (max 2 hops) | **35 (28 multi-hop, max 8 hops)** |
| Anti-Forensic / Shadow-Copy Indicators | 0 | **11** |
| Mundane Telemetry (`7036`/`1130`) in Anomaly Alerts | 6.52% | **0.0%** |

### 2. Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean $\pm$ Std, $N=559$/trial)

| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline IF (v1) | $0.305 \pm 0.146$ | $0.305 \pm 0.146$ | $0.305 \pm 0.146$ | $0.927 \pm 0.008$ | $0.374 \pm 0.097$ |
| Ablation: Contextual IF | $0.653 \pm 0.156$ | $0.653 \pm 0.156$ | $0.653 \pm 0.156$ | $0.965 \pm 0.008$ | $0.744 \pm 0.137$ |
| **NexusTrace-X Ensemble** | **$0.900 \pm 0.000$** | **$0.947 \pm 0.000$** | **$0.923 \pm 0.000$** | **$0.985 \pm 0.006$** | **$0.937 \pm 0.021$** |

![ROC and Precision-Recall Curves](reports/evaluation/fig1_anomaly_roc_pr.png)
![NIST Dataset Comparison](reports/evaluation/fig2_nist_comparison.png)

---

## Project Structure

```text
NexusTrace/
├── app.py                              # Flask API & SPA entry point
├── modules/                            # Core forensic, correlation, ML, graph & PDF modules
├── templates/dashboard.html            # Dark-mode Tailwind + Chart.js cyber dashboard
├── static/js/dashboard.js              # Interactive SPA controller, drawers & triage
├── data/raw/uploads/
│   ├── NexusTrace_NIST_demo_sample.csv # 914-record NIST Windows + NTFS sample
│   └── NexusTrace_Teacher_Demo_Case.csv# 32-record presentation demo dataset
├── experiments/evaluate_nexustrace.py  # Ablation benchmark & 300-DPI figure generator
├── reports/evaluation/                 # Generated benchmark tables & figures
├── scripts/                            # Dataset inspection & preparation utilities
├── tests/                              # Unit & integration test suites
└── TEACHER_DEMO_WALKTHROUGH.md         # 2-minute presentation walkthrough
```

---

## Quick Start

1. **Install dependencies** (requires Python 3.10+):
   ```powershell
   pip install -r requirements.txt
   pip install reportlab
   ```

2. **Run the web dashboard**:
   ```powershell
   python app.py
   ```
   Open `http://127.0.0.1:5000` in your browser. Click **`▶ Teacher Demo (32 Events)`** for a compact presentation walkthrough or **`▶ NIST Scan (914 Events)`** / **`Ingest CSV / Run Scan`** to analyze custom CSV, JSON, or PDF files.

3. **Run the test suites**:
   ```powershell
   python tests/test_incident_reconstruction.py
   python tests/test_correlation_engine.py
   python tests/test_windows_event_normalizer.py
   python tests/test_ntfs_normalizer.py
   python tests/test_nexustrace_x.py
   ```

---

## Forensic Soundness Notice
NexusTrace-X produces statistical leads, temporal-semantic bridges, and anomaly scores to assist human investigators. Temporal proximity and model scores do not independently establish causation, actor identity, or malicious intent without corroboration against original forensic artifacts.
