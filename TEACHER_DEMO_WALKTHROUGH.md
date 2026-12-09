# NexusTrace-X: Teacher Demo Walkthrough (32-Record Case)

**Dataset File:** `data/raw/uploads/NexusTrace_Teacher_Demo_Case.csv`  
**Quick Load Button in UI:** Click **`▶ Teacher Demo (32 Events)`** on the Overview screen (or inside **Ingest CSV / Run Scan**).

---

## Why This Demo Case Exists
Instead of explaining 914 raw records from the NIST dataset during a live presentation, this curated **32-record** scenario contains **20 routine background events** and **12 coordinated attack & anti-forensic events** spanning 12 minutes (`09:00` – `09:12`).

---

## Storyline Inside the 32 Records (Easy 2-Minute Explanation)

| Time | Evidence IDs | What Happened | What NexusTrace-X Proves |
| --- | --- | --- | --- |
| `09:00:00 – 09:04:45` | `T-WIN-001..007`, `T-NTFS-001..003` | Routine Windows `7036` service updates, standard logon/logoff, temp writes | Baseline routine telemetry (suppressed as `Normal`) |
| `09:05:00 – 09:05:15` | `T-WIN-008..012` | **3 Failed Logins (`4625`) → Successful Login (`4624`) → Special Privilege (`4672`)** | Multi-hop authentication escalation chain |
| `09:05:40 – 09:05:49` | `T-WIN-013..015` | **Account Created (`4720`) → Enabled (`4722`) → Added to Administrators (`4728`)** | Multi-hop account persistence chain (`svc_backup_x`) |
| `09:05:55` | `T-WIN-016` | **System Clock Changed (`4616`)** | Anti-forensic clock manipulation anchor |
| `09:06:01 – 09:06:12` | `T-NTFS-004..006` | **`stealth_drop.exe` deleted (`is_allocated=0`), `.lnk`/`$UsnJrnl` trace, and `VSS1` Shadow Copy match** | Cross-source Windows↔NTFS Hawkes bridge + Shadow-Copy Divergence |
| `09:07:00 – 09:12:00` | `T-WIN-017..023`, `T-NTFS-007..009` | Routine Defender/DHCP/DNS services & log rotation | Normal post-incident background |

---

## Step-by-Step Live Demo Script for Your Teacher

1. **Overview Tab:** Click **`▶ Teacher Demo (32 Events)`** and show the 4 KPI cards (`32` total records, `1` synthesized storyline `NT-STORY-001` with score `1.00`, `4` flagged anomalies, and `3` anti-forensic indicators).
2. **Provenance Storylines Drawer:** Click **`Provenance Storylines`** in the left sidebar to show **Dual-Hypothesis Reasoning** (*Investigative Hypothesis* vs. *Plausible Benign Counter-Hypothesis* — proving forensic soundness against confirmation bias).
3. **Record Processing Tab:** Click **`T-WIN-016` (Event 4616)** or **`T-NTFS-004` (`stealth_drop.exe`)** to open the **Slide-Over Inspection Drawer** with MITRE ATT&CK tactic, XAI feature attribution bars, and counterfactual hint.
4. **Analytics & Graphs Tab:** Toggle `1H / 24H / 7D` on the **Event & Entropy Timeline**, and point out the **Source Distribution** (`Windows Event Log` vs `NTFS File System`) and **Volume by Category** bar chart.
5. **Anomaly Detection Tab:** Drag the **Confidence Threshold Slider** to show dynamic filtering, and click **`Isolate`** on a critical alert to watch the **System Activity Feed** update in real time.
6. **PDF Report:** Click **`View PDF`** in the top bar to open the generated investigation report cleanly inside the browser.
