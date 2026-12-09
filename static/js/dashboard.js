(function () {
    "use strict";

    let currentCase = window.__INITIAL_CASE__ || null;
    let activeSeverity = "All";
    let activeRange = "1H";
    let triageStates = {}; // { evidence_id: "Isolated" | "Acknowledged" }
    let charts = { sparkline: null, timeline: null, sources: null, categories: null };

    const views = ["overview", "storyline", "records", "analytics", "anomalies"];

    function showAlert(message, isError) {
        const banner = document.getElementById("global-alert-banner");
        const textEl = document.getElementById("global-alert-text");
        if (!banner || !textEl) return;
        textEl.textContent = message;
        banner.className = isError
            ? "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-rose-500/15 border-rose-500/40 text-rose-200"
            : "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-emerald-500/15 border-emerald-500/40 text-emerald-200";
    }

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    // --------------------------------------------------------
    // 1. SPA NAVIGATION (NO PAGE RELOADS)
    // --------------------------------------------------------
    function switchView(viewName) {
        if (!views.includes(viewName)) viewName = "overview";
        views.forEach(v => {
            const sec = document.getElementById("view-" + v);
            if (sec) sec.classList.toggle("active", v === viewName);
        });
        document.querySelectorAll("#sidebar-nav .nav-btn").forEach(btn => {
            btn.classList.toggle("active", btn.getAttribute("data-view") === viewName);
        });
        const mob = document.getElementById("mobile-view-select");
        if (mob) mob.value = viewName;

        if (viewName === "analytics") renderAnalyticsCharts();
        if (viewName === "overview") renderOverviewSparkline();
    }

    document.querySelectorAll("#sidebar-nav .nav-btn").forEach(btn => {
        btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    });
    const mobSel = document.getElementById("mobile-view-select");
    if (mobSel) mobSel.addEventListener("change", () => switchView(mobSel.value));

    document.querySelectorAll(".kpi-jump").forEach(card => {
        card.addEventListener("click", () => switchView(card.getAttribute("data-jump")));
    });

    // --------------------------------------------------------
    // 2. SYSTEM ACTIVITY FEED
    // --------------------------------------------------------
    const activityLog = [];
    function pushActivity(message, tone) {
        const now = new Date().toISOString().slice(11, 19);
        activityLog.unshift({ time: now, message, tone: tone || "cyan" });
        if (activityLog.length > 18) activityLog.pop();
        renderActivityFeed();
    }

    function renderActivityFeed() {
        const box = document.getElementById("activity-feed");
        if (!box) return;
        const dotMap = {
            cyan: "bg-cyan-400",
            emerald: "bg-emerald-400",
            amber: "bg-amber-400",
            rose: "bg-rose-400",
            violet: "bg-violet-400"
        };
        box.innerHTML = activityLog.map(item => `
            <div class="flex items-start gap-2.5 p-2.5 rounded-xl bg-obsidian/70 border border-slate-800/80">
                <span class="w-2 h-2 rounded-full mt-1.5 shrink-0 ${dotMap[item.tone] || "bg-cyan-400"}"></span>
                <div class="min-w-0 flex-1">
                    <div class="text-slate-200 truncate">${escapeHtml(item.message)}</div>
                    <div class="font-mono text-[10px] text-slate-500">${item.time} UTC</div>
                </div>
            </div>
        `).join("");
    }

    // --------------------------------------------------------
    // 3. HYDRATE ALL SECTIONS FROM CURRENT CASE
    // --------------------------------------------------------
    function hydrateCase(data) {
        if (!data || typeof data.total_records !== "number") return;
        currentCase = data;
        triageStates = {};

        const dsName = String(data.dataset_name || "Dataset");
        const caseIdStr = String(data.case_id || "—");

        // Topbar & Sidebar metadata
        document.getElementById("sidebar-case-name").textContent = dsName;
        document.getElementById("sidebar-case-id").textContent = "ID: " + caseIdStr;
        document.getElementById("topbar-dataset-label").textContent = dsName;

        const pdfView = document.getElementById("btn-view-pdf");
        const pdfDown = document.getElementById("btn-download-pdf");
        if (pdfView) pdfView.href = `/export/report/${caseIdStr}/view`;
        if (pdfDown) pdfDown.href = `/export/report/${caseIdStr}`;

        // KPIs
        const totalRec = Number.isFinite(Number(data.total_records)) ? Number(data.total_records) : 0;
        const normRec = Number.isFinite(Number(data.normalized_events)) ? Number(data.normalized_events) : totalRec;
        const anomCount = Array.isArray(data.anomalies) ? data.anomalies.length : 0;
        const storyCount = Array.isArray(data.storylines) ? data.storylines.length : 0;
        const bridgeCount = (data.graph_metrics && Number(data.graph_metrics.cross_source_bridge_edges)) || (Array.isArray(data.correlations) ? data.correlations.length : 0);
        const afCount = Array.isArray(data.anti_forensic_indicators) ? data.anti_forensic_indicators.length : 0;
        const compRatio = (data.graph_metrics && Number(data.graph_metrics.compression_ratio)) || 0;

        document.getElementById("kpi-total-records").textContent = totalRec.toLocaleString();
        document.getElementById("kpi-normalized-events").textContent = normRec.toLocaleString();
        document.getElementById("kpi-anomalies-flagged").textContent = anomCount.toLocaleString();
        document.getElementById("kpi-storylines-count").textContent = storyCount.toLocaleString();
        document.getElementById("kpi-bridges-sub").textContent = `${bridgeCount} semantic bridges`;
        document.getElementById("kpi-anti-forensic-sub").textContent = `${afCount} anti-forensic signals`;
        document.getElementById("kpi-compression-sub").textContent = `${compRatio}x pair compression`;

        document.getElementById("nav-count-storylines").textContent = storyCount;
        document.getElementById("nav-count-records").textContent = (data.records_preview || []).length;
        document.getElementById("nav-count-anomalies").textContent = anomCount;

        // Seed Activity Feed
        activityLog.length = 0;
        pushActivity(`Loaded ${totalRec} records (${dsName})`, "cyan");
        pushActivity(`Synthesized ${storyCount} provenance storylines`, "emerald");
        if (afCount > 0) pushActivity(`Flagged ${afCount} anti-forensic / VSS signals`, "amber");
        pushActivity(`Contextual Ensemble flagged ${anomCount} anomalies`, "rose");

        renderOverviewSparkline();
        renderStorylineSection(0);
        renderRecordsTable();
        renderAnomalyTable();
        renderAnalyticsCharts();
    }

    // --------------------------------------------------------
    // 3B. TIMESTAMP-MATCHED INCIDENT STORYLINE VIEW
    // --------------------------------------------------------
    function renderStorylineSection(selectedIdx) {
        if (!currentCase) return;
        const storylines = currentCase.storylines || [];
        const pillsBox = document.getElementById("storyline-pills");
        const listBox = document.getElementById("storyline-timeline-list");
        const bridgesBody = document.getElementById("bridges-table-body");

        if (pillsBox) {
            pillsBox.innerHTML = storylines.map((sl, idx) => `
                <button type="button" data-sl-idx="${idx}" class="sl-select-btn px-3 py-1 rounded-lg font-mono text-xs border cursor-pointer transition ${
                    idx === selectedIdx
                        ? "bg-cyan-500/20 border-cyan-500/45 text-cyan-300 font-semibold"
                        : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                }">${escapeHtml(sl.storyline_id)} (${sl.node_count})</button>
            `).join("");
            pillsBox.querySelectorAll(".sl-select-btn").forEach(btn => {
                btn.addEventListener("click", () => renderStorylineSection(parseInt(btn.getAttribute("data-sl-idx"), 10)));
            });
        }

        const sl = storylines[selectedIdx] || null;
        if (!sl) {
            document.getElementById("sl-badge").textContent = "NO STORYLINE";
            document.getElementById("sl-title").textContent = "No multi-artifact storyline matched in this dataset.";
            document.getElementById("sl-span").textContent = "Span: 0 min";
            document.getElementById("sl-score").textContent = "Score: —";
            document.getElementById("sl-hyp-inv").textContent = "—";
            document.getElementById("sl-hyp-ben").textContent = "—";
            document.getElementById("sl-step-count").textContent = "0 steps";
            if (listBox) listBox.innerHTML = `<div class="text-xs text-slate-500">Upload a multi-source dataset or run the Teacher / NIST demo.</div>`;
        } else {
            document.getElementById("sl-badge").textContent = `${sl.storyline_id} · ${(sl.sources || []).join(" ↔ ")}`;
            document.getElementById("sl-title").textContent = sl.storyline_title;
            document.getElementById("sl-span").textContent = `Span: ${sl.span_minutes} min`;
            document.getElementById("sl-score").textContent = `Score: ${Number(sl.storyline_score).toFixed(2)}`;
            document.getElementById("sl-hyp-inv").textContent = sl.investigative_hypothesis;
            document.getElementById("sl-hyp-ben").textContent = sl.benign_counter_hypothesis;
            const steps = sl.timeline_steps || [];
            document.getElementById("sl-step-count").textContent = `${steps.length} chronological steps`;

            if (listBox) {
                listBox.innerHTML = steps.map((st, idx) => {
                    const isNtfs = (st.source || "").toLowerCase().includes("ntfs");
                    const isAnom = st.anomaly_label === "Anomaly";
                    const dotCol = isAnom ? "bg-rose-400" : (isNtfs ? "bg-emerald-400" : "bg-cyan-400");
                    const srcBadge = isNtfs
                        ? `<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[10px]">NTFS</span>`
                        : `<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[10px]">WINDOWS</span>`;
                    const deltaTag = idx === 0
                        ? `<span class="font-mono text-[10px] text-slate-400">T+0.0s (Origin)</span>`
                        : `<span class="font-mono text-[10px] px-2 py-0.5 rounded bg-violet-500/15 text-violet-300">+${st.delta_seconds ?? 0}s</span>`;
                    return `
                        <div class="flex items-start gap-3 p-3.5 rounded-xl bg-obsidian/80 border border-slate-800/90 hover:border-cyan-500/40 transition">
                            <div class="flex flex-col items-center pt-1">
                                <span class="w-2.5 h-2.5 rounded-full ${dotCol}"></span>
                            </div>
                            <div class="flex-1 min-w-0">
                                <div class="flex items-center justify-between flex-wrap gap-2">
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <span class="font-mono text-[11px] text-slate-300">${escapeHtml((st.timestamp || "").slice(0, 19).replace("T", " "))}</span>
                                        ${deltaTag}
                                        ${srcBadge}
                                        ${isAnom ? `<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono text-[10px]">ANOMALY</span>` : ""}
                                    </div>
                                    <span class="font-mono text-[10px] text-slate-500">${escapeHtml(st.evidence_id)}</span>
                                </div>
                                <div class="mt-1.5 flex items-center justify-between flex-wrap gap-2">
                                    <div>
                                        <span class="text-xs font-semibold text-white">${escapeHtml(st.event_type)}</span>
                                        <span class="text-xs text-slate-400"> · ${escapeHtml(st.artifact_label)}</span>
                                    </div>
                                    <span class="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300">${escapeHtml(st.match_reason || st.forensic_role)}</span>
                                </div>
                            </div>
                        </div>
                    `;
                }).join("");
            }
        }

        // Cross-source timestamp-matched bridges table
        const corrs = currentCase.correlations || [];
        document.getElementById("bridges-count-badge").textContent = `${corrs.length} matched pairs`;
        if (bridgesBody) {
            bridgesBody.innerHTML = corrs.slice(0, 30).map(c => `
                <tr class="hover:bg-cyan-500/5">
                    <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(c.cluster_id)}</td>
                    <td class="py-2.5 px-4 font-mono text-[11px] text-slate-300">${Number(c.time_difference_minutes || 0).toFixed(2)} min</td>
                    <td class="py-2.5 px-4 text-slate-200">${escapeHtml(c.causal_direction || "—")}</td>
                    <td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300 font-mono text-[10px]">${escapeHtml(c.bridge_type || "Temporal")}</span></td>
                    <td class="py-2.5 px-4 font-mono text-emerald-300 font-semibold">${Number(c.semantic_bridge_score || 0).toFixed(2)}</td>
                </tr>
            `).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">No cross-source timestamp bridges detected.</td></tr>`;
        }
    }

    // --------------------------------------------------------
    // 4. CHART.JS VISUALIZATIONS
    // --------------------------------------------------------
    function chartAvailable() {
        return typeof window.Chart !== "undefined";
    }

    function renderOverviewSparkline() {
        const canvas = document.getElementById("chart-overview-sparkline");
        if (!canvas || !currentCase || !chartAvailable()) return;

        const profile = currentCase.timeline_profile || [];
        const labels = profile.map(p => (p.timestamp || "").slice(11, 16) || "T");
        const counts = profile.map(p => p.event_count || 0);
        const peak = counts.length ? Math.max(...counts) : 0;
        document.getElementById("sparkline-peak-badge").textContent = `Peak: ${peak} ev/bin`;

        if (charts.sparkline) charts.sparkline.destroy();
        const ctx = canvas.getContext("2d");
        const grad = ctx.createLinearGradient(0, 0, 0, 220);
        grad.addColorStop(0, "rgba(6, 182, 212, 0.36)");
        grad.addColorStop(1, "rgba(6, 182, 212, 0.0)");

        charts.sparkline = new Chart(ctx, {
            type: "line",
            data: {
                labels,
                datasets: [{
                    label: "Event Density",
                    data: counts,
                    borderColor: "#06b6d4",
                    backgroundColor: grad,
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { display: false }, ticks: { color: "#64748b", maxTicksLimit: 8, font: { family: "JetBrains Mono", size: 10 } } },
                    y: { grid: { color: "rgba(51,65,85,0.35)" }, ticks: { color: "#64748b", font: { family: "JetBrains Mono", size: 10 } } }
                }
            }
        });
    }

    function renderAnalyticsCharts() {
        if (!currentCase || !chartAvailable()) return;

        // 4a. Multi-series Event Timeline
        const tlCanvas = document.getElementById("chart-timeline");
        if (tlCanvas) {
            const fullProfile = currentCase.timeline_profile || [];
            let sliceRatio = 1.0;
            if (activeRange === "1H") sliceRatio = 0.55;
            else if (activeRange === "24H") sliceRatio = 0.85;
            const take = Math.max(4, Math.ceil(fullProfile.length * sliceRatio));
            const profile = fullProfile.slice(-take);

            const labels = profile.map(p => (p.timestamp || "").slice(11, 16) || "T");
            const volumes = profile.map(p => p.event_count || 0);
            const entropies = profile.map(p => +(p.mean_entropy * 10).toFixed(2));
            const peaks = profile.map(p => +(p.max_anomaly * 40).toFixed(2));

            document.getElementById("analytics-range-pill").textContent = `Window: ${activeRange} (${profile.length} bins)`;

            if (charts.timeline) charts.timeline.destroy();
            charts.timeline = new Chart(tlCanvas.getContext("2d"), {
                type: "line",
                data: {
                    labels,
                    datasets: [
                        {
                            label: "Event Volume",
                            data: volumes,
                            borderColor: "#06b6d4",
                            backgroundColor: "rgba(6, 182, 212, 0.16)",
                            fill: true,
                            tension: 0.35,
                            borderWidth: 2
                        },
                        {
                            label: "Entropy Index (x10)",
                            data: entropies,
                            borderColor: "#8b5cf6",
                            backgroundColor: "rgba(139, 92, 246, 0.10)",
                            fill: true,
                            tension: 0.35,
                            borderWidth: 2
                        },
                        {
                            label: "Anomaly Risk (x40)",
                            data: peaks,
                            borderColor: "#f43f5e",
                            borderDash: [4, 4],
                            tension: 0.3,
                            borderWidth: 2,
                            pointRadius: 2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: { mode: "index", intersect: false },
                    plugins: {
                        legend: { labels: { color: "#cbd5e1", font: { size: 11 } } }
                    },
                    scales: {
                        x: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } },
                        y: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } }
                    }
                }
            });
        }

        // 4b. Source Distribution Doughnut
        const srcCanvas = document.getElementById("chart-sources");
        if (srcCanvas) {
            const sc = currentCase.source_counts || {};
            const labels = Object.keys(sc);
            const vals = Object.values(sc);
            if (charts.sources) charts.sources.destroy();
            charts.sources = new Chart(srcCanvas.getContext("2d"), {
                type: "doughnut",
                data: {
                    labels,
                    datasets: [{
                        data: vals,
                        backgroundColor: ["#06b6d4", "#8b5cf6", "#10b981", "#f59e0b"],
                        borderColor: "#0f172a",
                        borderWidth: 3
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "66%",
                    plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", padding: 14, font: { size: 11 } } } }
                }
            });
        }

        // 4c. Volume by Category Bar Chart
        const catCanvas = document.getElementById("chart-categories");
        if (catCanvas) {
            const rc = currentCase.role_counts || {};
            const labels = Object.keys(rc).map(k => k.replace(/_/g, " ").slice(0, 18));
            const vals = Object.values(rc);
            if (charts.categories) charts.categories.destroy();
            charts.categories = new Chart(catCanvas.getContext("2d"), {
                type: "bar",
                data: {
                    labels,
                    datasets: [{
                        label: "Records",
                        data: vals,
                        backgroundColor: "rgba(139, 92, 246, 0.72)",
                        borderColor: "#a78bfa",
                        borderWidth: 1,
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { display: false }, ticks: { color: "#94a3b8", font: { size: 10 } } },
                        y: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } }
                    }
                }
            });
        }
    }

    document.querySelectorAll("#time-range-toggles .range-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            activeRange = btn.getAttribute("data-range");
            document.querySelectorAll("#time-range-toggles .range-btn").forEach(b => {
                const isAct = b === btn;
                b.className = isAct
                    ? "range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold bg-cyan-500 text-slate-950 cursor-pointer"
                    : "range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold text-slate-400 hover:text-white cursor-pointer";
            });
            renderAnalyticsCharts();
        });
    });

    // --------------------------------------------------------
    // 5. RECORD PROCESSING TABLE & FILTERS
    // --------------------------------------------------------
    function severityBadge(sev) {
        if (sev === "Critical") return `<span class="px-2 py-0.5 rounded-full bg-rose-500/15 border border-rose-500/35 text-rose-300 font-mono text-[10px]">Critical</span>`;
        if (sev === "Suspicious") return `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 font-mono text-[10px]">Suspicious</span>`;
        return `<span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono text-[10px]">Normal</span>`;
    }

    function renderRecordsTable() {
        const tbody = document.getElementById("records-table-body");
        if (!tbody || !currentCase) return;

        const q = (document.getElementById("record-search")?.value || "").trim().toLowerCase();
        const hideRoutine = document.getElementById("toggle-hide-routine")?.checked || false;
        const rows = (currentCase.records_preview || []).filter(r => {
            if (activeSeverity !== "All" && r.severity !== activeSeverity) return false;
            if (hideRoutine && (r.event_type.includes("7036") || r.event_type.includes("1130"))) return false;
            if (q) {
                const hay = `${r.evidence_id} ${r.source} ${r.event_type} ${r.forensic_role} ${r.filename} ${r.description}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });

        document.getElementById("records-showing-badge").textContent = `${rows.length} shown`;

        tbody.innerHTML = rows.slice(0, 150).map(r => `
            <tr data-eid="${escapeHtml(r.evidence_id)}" class="record-row hover:bg-cyan-500/5 transition cursor-pointer">
                <td class="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHtml(r.timestamp.slice(0, 19).replace("T", " "))}</td>
                <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(r.evidence_id.slice(0, 18))}</td>
                <td class="py-2.5 px-4 text-slate-300">${escapeHtml(r.source)}</td>
                <td class="py-2.5 px-4">
                    <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                    <div class="font-mono text-[10px] text-slate-500">${escapeHtml(r.forensic_role)}</div>
                </td>
                <td class="py-2.5 px-4 font-mono text-slate-200">${Number(r.anomaly_score).toFixed(3)}</td>
                <td class="py-2.5 px-4">${severityBadge(r.severity)}</td>
            </tr>
        `).join("") || `<tr><td colspan="6" class="py-8 text-center text-slate-500">No records match the current filter.</td></tr>`;

        tbody.querySelectorAll(".record-row").forEach(tr => {
            tr.addEventListener("click", () => {
                const rec = (currentCase.records_preview || []).find(x => x.evidence_id === tr.getAttribute("data-eid"));
                if (rec) openRecordDrawer(rec);
            });
        });
    }

    document.getElementById("record-search")?.addEventListener("input", renderRecordsTable);
    document.getElementById("toggle-hide-routine")?.addEventListener("change", renderRecordsTable);
    document.querySelectorAll("#severity-pills .sev-pill").forEach(btn => {
        btn.addEventListener("click", () => {
            activeSeverity = btn.getAttribute("data-sev");
            document.querySelectorAll("#severity-pills .sev-pill").forEach(b => {
                const act = b === btn;
                b.className = act
                    ? "sev-pill px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 cursor-pointer"
                    : "sev-pill px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 cursor-pointer";
            });
            renderRecordsTable();
        });
    });

    // --------------------------------------------------------
    // 6. ANOMALY DETECTION THRESHOLD SLIDER & TRIAGE ACTIONS
    // --------------------------------------------------------
    function renderAnomalyTable() {
        const tbody = document.getElementById("anomaly-table-body");
        const slider = document.getElementById("anomaly-slider");
        if (!tbody || !slider || !currentCase) return;

        const thresh = parseFloat(slider.value);
        document.getElementById("anomaly-slider-value").textContent = thresh.toFixed(2);

        const flagged = (currentCase.records_preview || [])
            .filter(r => Number(r.anomaly_score) >= thresh)
            .sort((a, b) => b.anomaly_score - a.anomaly_score);

        document.getElementById("anomaly-threshold-count").textContent = `${flagged.length} active alerts`;

        tbody.innerHTML = flagged.slice(0, 100).map(r => {
            const pct = Math.min(100, Math.round(Number(r.anomaly_score) * 100));
            const state = triageStates[r.evidence_id] || "Open";
            const stateBadge = state === "Isolated"
                ? `<span class="px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-mono text-[10px]">Isolated</span>`
                : state === "Acknowledged"
                    ? `<span class="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono text-[10px]">Acknowledged</span>`
                    : `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/35 font-mono text-[10px]">Pending</span>`;

            return `
                <tr data-eid="${escapeHtml(r.evidence_id)}" class="anom-row hover:bg-slate-800/40 transition cursor-pointer">
                    <td class="py-3 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(r.evidence_id.slice(0, 18))}</td>
                    <td class="py-3 px-4">
                        <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                        <div class="font-mono text-[10px] text-slate-400">${escapeHtml(r.forensic_role)}</div>
                    </td>
                    <td class="py-3 px-4 min-w-[160px]">
                        <div class="flex items-center gap-2">
                            <div class="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
                                <div class="h-full bg-gradient-to-r from-cyan-400 via-amber-400 to-rose-500" style="width:${pct}%"></div>
                            </div>
                            <span class="font-mono text-[11px] text-slate-200 w-10 text-right">${pct}%</span>
                        </div>
                    </td>
                    <td class="py-3 px-4">${stateBadge}</td>
                    <td class="py-3 px-4 text-right space-x-1.5 whitespace-nowrap">
                        <button type="button" data-action="Isolated" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/35 text-rose-300 text-[11px] font-medium cursor-pointer">Isolate</button>
                        <button type="button" data-action="Acknowledged" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-300 text-[11px] font-medium cursor-pointer">Acknowledge</button>
                    </td>
                </tr>
            `;
        }).join("") || `<tr><td colspan="5" class="py-8 text-center text-slate-500">No records exceed threshold ${thresh.toFixed(2)}.</td></tr>`;

        tbody.querySelectorAll(".triage-btn").forEach(btn => {
            btn.addEventListener("click", (e) => {
                e.stopPropagation();
                const id = btn.getAttribute("data-id");
                const act = btn.getAttribute("data-action");
                triageStates[id] = act;
                pushActivity(`${act} artifact ${id.slice(0, 14)}`, act === "Isolated" ? "rose" : "emerald");
                renderAnomalyTable();
            });
        });

        tbody.querySelectorAll(".anom-row").forEach(tr => {
            tr.addEventListener("click", () => {
                const rec = (currentCase.records_preview || []).find(x => x.evidence_id === tr.getAttribute("data-eid"));
                if (rec) openRecordDrawer(rec);
            });
        });
    }

    document.getElementById("anomaly-slider")?.addEventListener("input", renderAnomalyTable);

    // --------------------------------------------------------
    // 7. SLIDE-OVER INSPECTION DRAWER (METADATA, STORYLINES, COPILOT)
    // --------------------------------------------------------
    const drawer = document.getElementById("detail-drawer");
    function openDrawer(badge, title, htmlBody) {
        document.getElementById("drawer-badge").textContent = badge;
        document.getElementById("drawer-title").textContent = title;
        document.getElementById("drawer-body").innerHTML = htmlBody;
        drawer.classList.remove("hidden");
    }
    function closeDrawer() {
        drawer.classList.add("hidden");
    }
    document.getElementById("drawer-close")?.addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop")?.addEventListener("click", closeDrawer);

    function openRecordDrawer(rec) {
        const driversHtml = (rec.top_drivers || []).map(d => `
            <div class="space-y-1">
                <div class="flex justify-between text-[11px] text-slate-300">
                    <span>${escapeHtml(d.label)} (${escapeHtml(d.direction)})</span>
                    <span class="font-mono">${d.contribution_pct}%</span>
                </div>
                <div class="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div class="h-full bg-gradient-to-r from-cyan-400 to-amber-400" style="width:${Math.min(100, d.contribution_pct)}%"></div>
                </div>
            </div>
        `).join("") || `<div class="text-slate-500">No feature deviations computed.</div>`;

        openDrawer("RECORD TELEMETRY", rec.event_type, `
            <div class="grid grid-cols-2 gap-2.5">
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">EVIDENCE ID</div>
                    <div class="font-mono text-cyan-300 break-all mt-0.5">${escapeHtml(rec.evidence_id)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">AI SCORE / SEVERITY</div>
                    <div class="font-mono text-white mt-0.5">${Number(rec.anomaly_score).toFixed(4)} · ${escapeHtml(rec.severity)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">TIMESTAMP</div>
                    <div class="font-mono text-slate-200 mt-0.5">${escapeHtml(rec.timestamp)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">MITRE TACTIC</div>
                    <div class="text-violet-300 mt-0.5">${escapeHtml(rec.mitre_tactic)}</div>
                </div>
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-1.5">
                <div class="text-[10px] text-slate-400 font-mono">DESCRIPTION / PATH</div>
                <div class="text-slate-200">${escapeHtml(rec.description || "N/A")}</div>
                ${rec.filename ? `<div class="font-mono text-[11px] text-emerald-300">${escapeHtml(rec.filename)}</div>` : ""}
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-2.5">
                <div class="text-[10px] text-cyan-400 font-mono">XAI FEATURE ATTRIBUTION</div>
                ${driversHtml}
                ${rec.counterfactual_hint ? `<div class="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-200 mt-2">${escapeHtml(rec.counterfactual_hint)}</div>` : ""}
            </div>
        `);
    }

    function openStorylinesDrawer() {
        if (!currentCase) return;
        const sls = currentCase.storylines || [];
        const html = sls.map(sl => `
            <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="font-mono text-[11px] text-cyan-300">${escapeHtml(sl.storyline_id)}</span>
                    <span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 font-mono text-[10px]">Score ${Number(sl.storyline_score).toFixed(2)}</span>
                </div>
                <div class="font-semibold text-white text-sm">${escapeHtml(sl.storyline_title)}</div>
                <div class="p-2.5 rounded-lg bg-amber-500/5 border-l-2 border-amber-400 text-slate-300">
                    <strong class="text-amber-300">Hypothesis:</strong> ${escapeHtml(sl.investigative_hypothesis)}
                </div>
                <div class="p-2.5 rounded-lg bg-emerald-500/5 border-l-2 border-emerald-400 text-slate-300">
                    <strong class="text-emerald-300">Benign Alt:</strong> ${escapeHtml(sl.benign_counter_hypothesis)}
                </div>
            </div>
        `).join("") || `<div class="text-slate-400">No storylines synthesized.</div>`;
        openDrawer("PROVENANCE GRAPH", "Synthesized Attack Storylines", html);
    }

    function openCopilotDrawer() {
        if (!currentCase) return;
        const brief = currentCase.ai_brief || {};
        const chips = (brief.recommended_prompts || []).map(p => `
            <button type="button" class="copilot-chip px-2.5 py-1 rounded-full bg-slate-900 hover:bg-cyan-500/15 border border-slate-700 hover:border-cyan-500/40 text-[11px] text-slate-300 cursor-pointer">${escapeHtml(p)}</button>
        `).join("");

        openDrawer("AI FORENSIC COPILOT", brief.headline || "Case Intelligence", `
            <div class="flex flex-wrap gap-1.5">${chips}</div>
            <div class="flex gap-2">
                <input type="text" id="drawer-copilot-q" placeholder="Ask about storylines, Event 4616, XAI..." class="flex-1 px-3 py-2 rounded-xl bg-obsidian border border-slate-700 focus:border-cyan-500 text-xs text-white outline-none">
                <button type="button" id="drawer-copilot-send" class="px-3.5 py-2 rounded-xl bg-cyan-500 text-slate-950 font-semibold text-xs cursor-pointer">Ask</button>
            </div>
            <div id="drawer-copilot-ans" class="hidden p-3.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-slate-200 leading-relaxed"></div>
        `);

        async function runQuery(text) {
            const qInput = document.getElementById("drawer-copilot-q");
            const ansBox = document.getElementById("drawer-copilot-ans");
            if (text && qInput) qInput.value = text;
            const q = (qInput?.value || "").trim();
            if (!q || !ansBox) return;
            ansBox.classList.remove("hidden");
            ansBox.textContent = "Analyzing telemetry...";
            const res = await fetch("/api/ai-copilot", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ case_id: currentCase.case_id, query: q })
            });
            const payload = await res.json();
            ansBox.textContent = payload.answer || payload.error || "No response.";
        }

        document.getElementById("drawer-copilot-send")?.addEventListener("click", () => runQuery());
        document.querySelectorAll(".copilot-chip").forEach(c => c.addEventListener("click", () => runQuery(c.textContent.trim())));
    }

    document.getElementById("btn-open-storylines")?.addEventListener("click", () => switchView("storyline"));
    document.getElementById("kpi-pipeline-card")?.addEventListener("click", () => switchView("storyline"));
    document.getElementById("btn-open-copilot")?.addEventListener("click", openCopilotDrawer);
    document.getElementById("qa-open-copilot")?.addEventListener("click", openCopilotDrawer);

    // --------------------------------------------------------
    // 8. INGESTION MODAL & SIMULATED MULTI-STAGE SCAN PROGRESS
    // --------------------------------------------------------
    const ingestModal = document.getElementById("ingest-modal");
    function openIngest() {
        const errBox = document.getElementById("ingest-error");
        if (errBox) {
            errBox.textContent = "";
            errBox.classList.add("hidden");
        }
        ingestModal.classList.remove("hidden");
        ingestModal.classList.add("flex");
    }
    function closeIngest() {
        ingestModal.classList.add("hidden");
        ingestModal.classList.remove("flex");
    }
    document.getElementById("btn-open-ingest")?.addEventListener("click", openIngest);
    document.getElementById("ingest-close")?.addEventListener("click", closeIngest);
    document.getElementById("ingest-backdrop")?.addEventListener("click", closeIngest);

    async function executeScan(url, formData) {
        closeIngest();
        document.getElementById("global-alert-banner")?.classList.add("hidden");
        const bar = document.getElementById("scan-progress-bar");
        const fill = document.getElementById("scan-progress-fill");
        const stage = document.getElementById("scan-stage-label");
        const pct = document.getElementById("scan-pct-label");

        fill.style.width = "5%";
        bar.classList.remove("hidden");
        const stages = [
            [18, "Normalizing timestamps & verifying SHA-256..."],
            [46, "Scoring Hawkes cross-source bridges..."],
            [74, "Running Contextual Tri-Model Ensemble & Markov AI..."],
            [90, "Synthesizing Provenance Graph storylines..."]
        ];
        let step = 0;
        const timer = setInterval(() => {
            if (step < stages.length) {
                fill.style.width = stages[step][0] + "%";
                stage.textContent = stages[step][1];
                pct.textContent = stages[step][0] + "%";
                step++;
            }
        }, 320);

        try {
            const opts = { method: "POST", cache: "no-store" };
            if (formData) opts.body = formData;
            const res = await fetch(url, opts);
            const rawText = await res.text();
            let data = null;
            try {
                data = JSON.parse(rawText);
            } catch (_parseErr) {
                data = { error: `Invalid server response (HTTP ${res.status}). Restart app.py if files were updated.` };
            }
            clearInterval(timer);

            const invalidPayload = !res.ok || !data || data.error || typeof data.total_records !== "number";
            if (invalidPayload) {
                bar.classList.add("hidden");
                const errMsg = (data && data.error) ? data.error : `Scan failed (HTTP ${res.status}).`;
                pushActivity(errMsg, "rose");
                showAlert(errMsg, true);
                return;
            }

            fill.style.width = "100%";
            stage.textContent = "Analysis complete.";
            pct.textContent = "100%";
            hydrateCase(data);
            showAlert(`Processed ${data.total_records} records from ${data.dataset_name || "uploaded file"}.`, false);
            setTimeout(() => bar.classList.add("hidden"), 700);
        } catch (err) {
            clearInterval(timer);
            bar.classList.add("hidden");
            const msg = `Connection failed: ${err?.message || "Check that app.py is running on port 5000."}`;
            pushActivity(msg, "rose");
            showAlert(msg, true);
        }
    }

    document.getElementById("modal-run-teacher")?.addEventListener("click", () => executeScan("/api/analyze-teacher-demo"));
    document.getElementById("qa-run-teacher")?.addEventListener("click", () => executeScan("/api/analyze-teacher-demo"));
    document.getElementById("modal-run-nist")?.addEventListener("click", () => executeScan("/api/analyze-sample"));
    document.getElementById("qa-run-nist")?.addEventListener("click", () => executeScan("/api/analyze-sample"));

    document.getElementById("csv-upload-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fileInput = document.getElementById("csv-file-input");
        const errBox = document.getElementById("ingest-error");
        const appendToggle = document.getElementById("upload-append-toggle");
        if (!fileInput?.files?.length) {
            errBox.textContent = "Please choose a CSV, JSON, or PDF file first.";
            errBox.classList.remove("hidden");
            return;
        }
        errBox.classList.add("hidden");
        const chosenFile = fileInput.files[0];
        const fd = new FormData();
        fd.append("evidence_file", chosenFile);
        if (appendToggle?.checked && currentCase?.case_id) {
            fd.append("append_case_id", currentCase.case_id);
        }
        // Reset file input immediately so selecting the same file again always fires change/submit
        fileInput.value = "";
        await executeScan("/api/analyze", fd);
    });

    // --------------------------------------------------------
    // BOOTSTRAP
    // --------------------------------------------------------
    if (currentCase) {
        hydrateCase(currentCase);
    } else {
        executeScan("/api/analyze-sample");
    }
    switchView(window.__INITIAL_SECTION__ || "overview");
})();
