(function () {
    "use strict";

    let currentCase = window.__INITIAL_CASE__ || null;
    let activeSeverity = "All";
    let selectedBraidIdx = 0;
    let conformalAlpha = 0.05;
    let triageStates = {};

    const views = ["overview", "analytics", "storyline", "records", "anomalies"];

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function showAlert(message, isError) {
        const banner = document.getElementById("global-alert-banner");
        const textEl = document.getElementById("global-alert-text");
        if (!banner || !textEl) return;
        textEl.textContent = message;
        banner.className = isError
            ? "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-rose-500/15 border-rose-500/40 text-rose-200"
            : "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-emerald-500/15 border-emerald-500/40 text-emerald-200";
    }

    // --------------------------------------------------------
    // 1. SPA NAVIGATION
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

        if (viewName === "overview") renderDualHelix(selectedBraidIdx);
        if (viewName === "analytics") renderConformalPhaseSpace();
    }

    document.querySelectorAll("#sidebar-nav .nav-btn").forEach(btn => {
        btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    });
    const mobSel = document.getElementById("mobile-view-select");
    if (mobSel) mobSel.addEventListener("change", () => switchView(mobSel.value));

    // --------------------------------------------------------
    // 2. CASE HYDRATION
    // --------------------------------------------------------
    function hydrateCase(data) {
        if (!data || typeof data.total_records !== "number") return;
        currentCase = data;
        triageStates = {};
        selectedBraidIdx = 0;

        const dsName = String(data.dataset_name || "Dataset");
        const caseIdStr = String(data.case_id || "—");

        document.getElementById("sidebar-case-name").textContent = dsName;
        document.getElementById("sidebar-case-id").textContent = "ID: " + caseIdStr;
        document.getElementById("topbar-dataset-label").textContent = dsName;

        const pdfView = document.getElementById("btn-view-pdf");
        const pdfDown = document.getElementById("btn-download-pdf");
        if (pdfView) pdfView.href = `/export/report/${caseIdStr}/view`;
        if (pdfDown) pdfDown.href = `/export/report/${caseIdStr}`;

        const totalRec = Number(data.total_records) || 0;
        const causalLinks = data.causal_links || [];
        const causalSum = data.causal_summary || {};
        const braids = data.mdl_braids || [];
        const mdlMet = data.mdl_metrics || {};
        const pts = data.phase_space_points || [];
        const confCount = pts.filter(p => Number(p.conformal_p_value) <= conformalAlpha).length;

        document.getElementById("helix-badge-records").textContent = `${totalRec.toLocaleString()} events`;
        document.getElementById("helix-badge-suppression").textContent = `Δλ suppression: ${Number(causalSum.suppression_rate_pct || 0).toFixed(1)}%`;
        document.getElementById("helix-badge-mdl").textContent = `MDL Ratio: ${Number(mdlMet.mdl_compression_ratio || 1.0).toFixed(2)}x`;
        document.getElementById("helix-badge-conformal").textContent = `α=${conformalAlpha.toFixed(2)} Alerts: ${confCount}`;

        document.getElementById("nav-count-links").textContent = causalLinks.length;
        document.getElementById("nav-count-conformal").textContent = confCount;
        document.getElementById("nav-count-storylines").textContent = braids.length;
        document.getElementById("nav-count-records").textContent = (data.records_preview || []).length;
        document.getElementById("nav-count-anomalies").textContent = (data.anomalies || []).length;

        renderDualHelix(selectedBraidIdx);
        renderConformalPhaseSpace();
        renderMdlBraidSection(selectedBraidIdx);
        renderRecordsTable();
        renderAnomalyTable();
    }

    // --------------------------------------------------------
    // 3. DUAL-HELIX CAUSAL BRAID CANVAS (SVG)
    // --------------------------------------------------------
    function renderDualHelix(braidIdx) {
        const svg = document.getElementById("dual-helix-svg");
        const selector = document.getElementById("helix-braid-selector");
        if (!svg || !currentCase) return;

        const braids = currentCase.mdl_braids || [];
        if (braidIdx >= braids.length) braidIdx = 0;
        selectedBraidIdx = braidIdx;

        if (selector) {
            const buttons = [
                `<button type="button" data-helix-idx="-1" class="hx-btn px-2.5 py-1 rounded-lg font-mono text-[11px] border cursor-pointer transition ${
                    braidIdx === -1 ? "bg-cyan-500/20 border-cyan-500/45 text-cyan-300" : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                }">All Links (${(currentCase.causal_links || []).length})</button>`
            ];
            braids.slice(0, 6).forEach((b, idx) => {
                buttons.push(
                    `<button type="button" data-helix-idx="${idx}" class="hx-btn px-2.5 py-1 rounded-lg font-mono text-[11px] border cursor-pointer transition ${
                        idx === braidIdx ? "bg-cyan-500/20 border-cyan-500/45 text-cyan-300 font-semibold" : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                    }">${escapeHtml(b.braid_id)}</button>`
                );
            });
            selector.innerHTML = buttons.join("");
            selector.querySelectorAll(".hx-btn").forEach(btn => {
                btn.addEventListener("click", () => renderDualHelix(parseInt(btn.getAttribute("data-helix-idx"), 10)));
            });
        }

        const activeLinks = (braidIdx >= 0 && braids[braidIdx])
            ? (braids[braidIdx].links || []).slice(0, 36)
            : (currentCase.causal_links || []).slice(0, 36);

        const activeBraid = braids[braidIdx >= 0 ? braidIdx : 0] || null;

        // Collect Windows & NTFS nodes chronologically from active links (or braid nodes fallback)
        const winMap = new Map();
        const ntfsMap = new Map();
        activeLinks.forEach(lk => {
            if (!winMap.has(lk.win_id)) {
                winMap.set(lk.win_id, { id: lk.win_id, ts: lk.win_timestamp, label: lk.win_event_type || lk.win_role, role: lk.win_role });
            }
            if (!ntfsMap.has(lk.ntfs_id)) {
                ntfsMap.set(lk.ntfs_id, { id: lk.ntfs_id, ts: lk.ntfs_timestamp, label: lk.ntfs_artifact || lk.ntfs_event_type, role: lk.ntfs_role });
            }
        });
        if (winMap.size === 0 && activeBraid) {
            (activeBraid.nodes || []).forEach(n => {
                if ((n.source || "").toLowerCase().includes("ntfs")) {
                    ntfsMap.set(n.evidence_id, { id: n.evidence_id, ts: n.timestamp, label: n.artifact_label, role: n.forensic_role });
                } else {
                    winMap.set(n.evidence_id, { id: n.evidence_id, ts: n.timestamp, label: n.event_type, role: n.forensic_role });
                }
            });
        }

        const winNodes = Array.from(winMap.values()).sort((a, b) => a.ts.localeCompare(b.ts)).slice(0, 18);
        const ntfsNodes = Array.from(ntfsMap.values()).sort((a, b) => a.ts.localeCompare(b.ts)).slice(0, 18);

        if (winNodes.length === 0 && ntfsNodes.length === 0) {
            svg.innerHTML = `<text x="560" y="190" text-anchor="middle" fill="#64748b" font-family="JetBrains Mono" font-size="13">No cross-source Windows → NTFS causal excitation arcs in this slice.</text>`;
            return;
        }

        const W_SVG = 1120;
        const PAD_X = 85;
        const USABLE_W = W_SVG - PAD_X * 2;
        const Y_WIN = 92;
        const Y_NTFS = 286;

        // Global timestamp bounds for proportional helical projection
        const allTs = [...winNodes, ...ntfsNodes].map(n => Date.parse(n.ts) || 0).filter(t => t > 0);
        const minTs = allTs.length ? Math.min(...allTs) : 0;
        const maxTs = allTs.length ? Math.max(...allTs) : 1;
        const spanTs = Math.max(1000, maxTs - minTs);

        function assignPositions(list, yPos) {
            const out = new Map();
            const k = list.length;
            list.forEach((item, idx) => {
                const tVal = Date.parse(item.ts) || 0;
                const timeFrac = k > 1 ? 0.22 * ((tVal - minTs) / spanTs) + 0.78 * (idx / (k - 1)) : 0.5;
                const x = PAD_X + timeFrac * USABLE_W;
                out.set(item.id, { ...item, x, y: yPos });
            });
            return out;
        }

        const winPos = assignPositions(winNodes, Y_WIN);
        const ntfsPos = assignPositions(ntfsNodes, Y_NTFS);

        const parts = [];
        // Defs + Strand Guides
        parts.push(`
            <defs>
                <linearGradient id="winRail" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stop-color="#06b6d4" stop-opacity="0.15"/>
                    <stop offset="50%" stop-color="#22d3ee" stop-opacity="0.75"/>
                    <stop offset="100%" stop-color="#06b6d4" stop-opacity="0.15"/>
                </linearGradient>
                <linearGradient id="ntfsRail" x1="0" y1="0" x2="1" y2="0">
                    <stop offset="0%" stop-color="#10b981" stop-opacity="0.15"/>
                    <stop offset="50%" stop-color="#34d399" stop-opacity="0.75"/>
                    <stop offset="100%" stop-color="#10b981" stop-opacity="0.15"/>
                </linearGradient>
            </defs>
            <text x="20" y="24" fill="#22d3ee" font-family="JetBrains Mono" font-size="11" font-weight="600">UPPER HELIX · WINDOWS EVENT LOG (W)</text>
            <line x1="20" y1="${Y_WIN}" x2="${W_SVG - 20}" y2="${Y_WIN}" stroke="url(#winRail)" stroke-width="2.5"/>
            <text x="20" y="${Y_NTFS + 62}" fill="#34d399" font-family="JetBrains Mono" font-size="11" font-weight="600">LOWER HELIX · NTFS FILE SYSTEM ($MFT / N)</text>
            <line x1="20" y1="${Y_NTFS}" x2="${W_SVG - 20}" y2="${Y_NTFS}" stroke="url(#ntfsRail)" stroke-width="2.5"/>
        `);

        // Causal Excitation Arcs (Cubic Bezier W -> N)
        activeLinks.forEach((lk, idx) => {
            const pW = winPos.get(lk.win_id);
            const pN = ntfsPos.get(lk.ntfs_id);
            if (!pW || !pN) return;

            const dl = Math.max(0.05, Number(lk.delta_lambda || 0.1));
            const sw = Math.min(5.2, Math.max(1.4, 1.2 + dl * 5.0));
            const isHighAnti = dl >= 0.40 || lk.win_role === "CLOCK_MODIFICATION" || lk.ntfs_role === "DELETED_OR_UNALLOCATED_ARTIFACT";
            const stroke = lk.sid_verified ? "#10b981" : (isHighAnti ? "#f43f5e" : "#22d3ee");
            const dash = lk.sid_verified ? "" : 'stroke-dasharray="6,4"';
            const midY = (pW.y + pN.y) / 2;
            const dAttr = `M ${pW.x.toFixed(1)} ${pW.y + 8} C ${pW.x.toFixed(1)} ${midY}, ${pN.x.toFixed(1)} ${midY}, ${pN.x.toFixed(1)} ${pN.y - 8}`;

            parts.push(
                `<path d="${dAttr}" fill="none" stroke="${stroke}" stroke-width="${sw.toFixed(2)}" ${dash} stroke-opacity="0.72" class="helix-arc" data-link-idx="${idx}"/>`
            );
        });

        // Windows Upper Nodes
        winNodes.forEach((item, i) => {
            const p = winPos.get(item.id);
            const rawLbl = (item.label || item.id)
                .replace("Windows Event ", "Evt ")
                .replace("Group Membership Changed", "GrpMod")
                .replace("User Account Created", "AcctNew")
                .slice(0, 11);
            const shortLbl = escapeHtml(rawLbl);
            const tier = i % 3;
            const lblY = tier === 0 ? (p.y - 16) : (tier === 1 ? (p.y - 30) : (p.y - 44));
            parts.push(`
                <g class="helix-node cursor-pointer" data-eid="${escapeHtml(item.id)}">
                    <circle cx="${p.x.toFixed(1)}" cy="${p.y}" r="7.5" fill="#082f49" stroke="#22d3ee" stroke-width="2"/>
                    <text x="${p.x.toFixed(1)}" y="${lblY}" text-anchor="middle" fill="#cbd5e1" font-family="JetBrains Mono" font-size="9.5">${shortLbl}</text>
                </g>
            `);
        });

        // NTFS Lower Nodes
        ntfsNodes.forEach((item, i) => {
            const p = ntfsPos.get(item.id);
            const baseName = (item.label || item.id).split("\\").pop().split("/").pop().slice(0, 15);
            const lblY = (i % 2 === 0) ? (p.y + 21) : (p.y + 34);
            const isDanger = item.role === "DELETED_OR_UNALLOCATED_ARTIFACT" || item.role === "EXECUTABLE_ARTIFACT";
            parts.push(`
                <g class="helix-node cursor-pointer" data-eid="${escapeHtml(item.id)}">
                    <rect x="${(p.x - 6.5).toFixed(1)}" y="${p.y - 6.5}" width="13" height="13" rx="3" fill="${isDanger ? "#4c0519" : "#064e3b"}" stroke="${isDanger ? "#fb7185" : "#34d399"}" stroke-width="2"/>
                    <text x="${p.x.toFixed(1)}" y="${lblY}" text-anchor="middle" fill="${isDanger ? "#fda4af" : "#a7f3d0"}" font-family="JetBrains Mono" font-size="9.5">${escapeHtml(baseName)}</text>
                </g>
            `);
        });

        svg.innerHTML = parts.join("");

        function inspectArc(idx) {
            const lk = activeLinks[idx];
            if (!lk) return;
            document.getElementById("ins-link-id").textContent = `${lk.link_id} (${lk.win_id.slice(0, 10)}→${lk.ntfs_id.slice(0, 10)})`;
            document.getElementById("ins-dt").textContent = `${lk.dt_seconds >= 0 ? "+" : ""}${lk.dt_seconds} s (${lk.time_difference_minutes} min)`;
            document.getElementById("ins-lambda").textContent = `${lk.lambda_forward} / ${lk.lambda_reverse} / Δλ=${lk.delta_lambda}`;
            document.getElementById("ins-epoch").textContent = lk.epoch_placeholder_check || "VERIFIED_VALID";
            document.getElementById("ins-sid").textContent = lk.attribution_status || "TEMPORAL_LEAD_ONLY";
        }

        svg.querySelectorAll(".helix-arc").forEach(el => {
            const idx = parseInt(el.getAttribute("data-link-idx"), 10);
            el.addEventListener("mouseenter", () => inspectArc(idx));
            el.addEventListener("click", () => {
                inspectArc(idx);
                const lk = activeLinks[idx];
                const matchingBraid = braids.find(b =>
                    (b.nodes || []).some(n => n.evidence_id === lk.win_id || n.evidence_id === lk.ntfs_id)
                ) || activeBraid;
                if (matchingBraid) openBraidProofDrawer(matchingBraid);
            });
        });

        svg.querySelectorAll(".helix-node").forEach(el => {
            el.addEventListener("click", () => {
                const eid = el.getAttribute("data-eid");
                const rec = (currentCase.records_preview || []).find(r => r.evidence_id === eid);
                if (rec) openRecordDrawer(rec);
                else if (activeBraid) openBraidProofDrawer(activeBraid);
            });
        });

        if (activeLinks.length > 0) inspectArc(0);
    }

    // --------------------------------------------------------
    // 4. CONFORMAL PHASE-SPACE HORIZON PLOT (SVG)
    // --------------------------------------------------------
    function renderConformalPhaseSpace() {
        const svg = document.getElementById("conformal-phase-svg");
        const slider = document.getElementById("conformal-alpha-slider");
        if (!svg || !currentCase) return;

        if (slider) conformalAlpha = parseFloat(slider.value);
        const alphaLabel = document.getElementById("conformal-alpha-val");
        if (alphaLabel) alphaLabel.textContent = `α = ${conformalAlpha.toFixed(2)}`;

        const pts = currentCase.phase_space_points || [];
        if (pts.length === 0) {
            svg.innerHTML = `<text x="550" y="205" text-anchor="middle" fill="#64748b" font-family="JetBrains Mono" font-size="13">No calibration points available.</text>`;
            return;
        }

        const flaggedPts = pts.filter(p => Number(p.conformal_p_value) <= conformalAlpha);
        const jointPts = flaggedPts.filter(p => Number(p.delta_lambda) > 0.05);

        document.getElementById("phase-flagged-pill").textContent = `${flaggedPts.length} conformal alerts (p ≤ ${conformalAlpha.toFixed(2)})`;
        document.getElementById("phase-joint-pill").textContent = `${jointPts.length} causal+conformal leads`;
        document.getElementById("nav-count-conformal").textContent = flaggedPts.length;
        document.getElementById("helix-badge-conformal").textContent = `α=${conformalAlpha.toFixed(2)} Alerts: ${flaggedPts.length}`;

        const W = 1100;
        const H = 410;
        const ML = 75, MR = 35, MT = 28, MB = 52;
        const PW = W - ML - MR;
        const PH = H - MT - MB;

        const lifts = pts.map(p => Number(p.delta_lambda || 0));
        const minX = Math.min(-0.2, Math.min(...lifts) - 0.05);
        const maxX = Math.max(0.6, Math.max(...lifts) + 0.08);
        const spanX = Math.max(0.4, maxX - minX);

        const xMap = v => ML + ((v - minX) / spanX) * PW;
        const yMap = v => MT + (1.0 - Math.max(0.0, Math.min(1.0, v))) * PH;

        const horizonScore = 1.0 - conformalAlpha;
        const yHorizon = yMap(horizonScore);
        const xZero = xMap(0.05);

        const parts = [];
        // Grid lines
        [0.0, 0.25, 0.50, 0.75, 0.90, 1.0].forEach(yv => {
            const yy = yMap(yv);
            parts.push(`<line x1="${ML}" y1="${yy.toFixed(1)}" x2="${W - MR}" y2="${yy.toFixed(1)}" stroke="#1e293b" stroke-width="1"/>`);
            parts.push(`<text x="${ML - 10}" y="${(yy + 4).toFixed(1)}" text-anchor="end" fill="#64748b" font-family="JetBrains Mono" font-size="10">${yv.toFixed(2)}</text>`);
        });

        // X-axis numeric ticks + Causal lift threshold vertical line (Delta_lambda = 0.05)
        const tickCount = 6;
        for (let t = 0; t <= tickCount; t++) {
            const xv = minX + (spanX * t) / tickCount;
            const xx = xMap(xv);
            parts.push(`<line x1="${xx.toFixed(1)}" y1="${MT}" x2="${xx.toFixed(1)}" y2="${H - MB}" stroke="#1e293b" stroke-width="0.8"/>`);
            parts.push(`<text x="${xx.toFixed(1)}" y="${H - MB + 16}" text-anchor="middle" fill="#64748b" font-family="JetBrains Mono" font-size="9.5">${xv.toFixed(2)}</text>`);
        }
        parts.push(`<line x1="${xZero.toFixed(1)}" y1="${MT}" x2="${xZero.toFixed(1)}" y2="${H - MB}" stroke="#38bdf8" stroke-dasharray="4,4" stroke-width="1.2" stroke-opacity="0.6"/>`);
        parts.push(`<text x="${(xZero + 6).toFixed(1)}" y="${H - MB - 10}" fill="#7dd3fc" font-family="JetBrains Mono" font-size="9.5">Δλ = 0.05 Causal Cutoff</text>`);

        // Conformal Alarm Shaded Region above Horizon
        parts.push(`<rect x="${ML}" y="${MT}" width="${PW}" height="${Math.max(0, yHorizon - MT).toFixed(1)}" fill="rgba(244, 63, 94, 0.08)"/>`);
        parts.push(`<line x1="${ML}" y1="${yHorizon.toFixed(1)}" x2="${W - MR}" y2="${yHorizon.toFixed(1)}" stroke="#f43f5e" stroke-width="2" stroke-dasharray="7,4"/>`);
        parts.push(`<text x="${W - MR - 8}" y="${(yHorizon - 7).toFixed(1)}" text-anchor="end" fill="#fda4af" font-family="JetBrains Mono" font-size="10.5" font-weight="600">CONFORMAL HORIZON 1 − α = ${horizonScore.toFixed(2)}</text>`);

        // Axes labels
        parts.push(`<line x1="${ML}" y1="${MT}" x2="${ML}" y2="${H - MB}" stroke="#475569" stroke-width="1.5"/>`);
        parts.push(`<line x1="${ML}" y1="${H - MB}" x2="${W - MR}" y2="${H - MB}" stroke="#475569" stroke-width="1.5"/>`);
        parts.push(`<text x="${(ML + PW / 2).toFixed(1)}" y="${H - 14}" text-anchor="middle" fill="#94a3b8" font-family="JetBrains Mono" font-size="11">Asymmetric Hawkes Causal Lift (Δλ = λ_W→N − λ_N→W)</text>`);
        parts.push(`<text x="18" y="${(MT + PH / 2).toFixed(1)}" text-anchor="middle" fill="#94a3b8" font-family="JetBrains Mono" font-size="11" transform="rotate(-90 18 ${(MT + PH / 2).toFixed(1)})">Conformal Non-Conformity (1 − p_i)</text>`);

        // Plot events
        pts.forEach((pt, idx) => {
            const cx = xMap(Number(pt.delta_lambda || 0));
            const cy = yMap(Number(pt.nonconformity_score || 0));
            const isAlert = Number(pt.conformal_p_value) <= conformalAlpha;
            const isCausalAlert = isAlert && Number(pt.delta_lambda) > 0.05;
            const fill = isCausalAlert ? "#f43f5e" : (isAlert ? "#f59e0b" : "#22d3ee");
            const r = isCausalAlert ? 5.2 : (isAlert ? 4.3 : 2.9);
            const op = isAlert ? 0.92 : 0.42;

            parts.push(
                `<circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${r}" fill="${fill}" fill-opacity="${op}" stroke="#0f172a" stroke-width="0.8" class="phase-dot" data-pt-idx="${idx}"/>`
            );
        });

        svg.innerHTML = parts.join("");

        svg.querySelectorAll(".phase-dot").forEach(el => {
            const idx = parseInt(el.getAttribute("data-pt-idx"), 10);
            const pt = pts[idx];
            el.addEventListener("mouseenter", () => {
                const strip = document.getElementById("phase-hover-strip");
                if (strip && pt) {
                    strip.textContent = `${pt.evidence_id} | ${pt.event_type} (${pt.forensic_role}) | Δλ=${Number(pt.delta_lambda).toFixed(3)} | 1−p_i=${Number(pt.nonconformity_score).toFixed(4)} | p_i=${Number(pt.conformal_p_value).toFixed(5)}`;
                }
            });
            el.addEventListener("click", () => {
                if (!pt) return;
                const rec = (currentCase.records_preview || []).find(r => r.evidence_id === pt.evidence_id);
                if (rec) openRecordDrawer(rec);
            });
        });
    }

    document.getElementById("conformal-alpha-slider")?.addEventListener("input", renderConformalPhaseSpace);

    // --------------------------------------------------------
    // 5. MDL CAUSAL BRAIDS SECTION
    // --------------------------------------------------------
    function renderMdlBraidSection(selectedIdx) {
        if (!currentCase) return;
        const braids = currentCase.mdl_braids || [];
        if (selectedIdx < 0 || selectedIdx >= braids.length) selectedIdx = 0;

        const pillsBox = document.getElementById("storyline-pills");
        const listBox = document.getElementById("storyline-timeline-list");
        const bridgesBody = document.getElementById("bridges-table-body");

        if (pillsBox) {
            pillsBox.innerHTML = braids.map((b, idx) => `
                <button type="button" data-sl-idx="${idx}" class="sl-select-btn px-3 py-1 rounded-lg font-mono text-xs border cursor-pointer transition ${
                    idx === selectedIdx
                        ? "bg-cyan-500/20 border-cyan-500/45 text-cyan-300 font-semibold"
                        : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                }">${escapeHtml(b.braid_id)} (${b.node_count})</button>
            `).join("");
            pillsBox.querySelectorAll(".sl-select-btn").forEach(btn => {
                btn.addEventListener("click", () => renderMdlBraidSection(parseInt(btn.getAttribute("data-sl-idx"), 10)));
            });
        }

        const br = braids[selectedIdx] || null;
        if (!br) {
            document.getElementById("sl-badge").textContent = "NO BRAID";
            document.getElementById("sl-title").textContent = "No causal Windows → NTFS braids detected.";
            document.getElementById("sl-mdl-bits").textContent = "MDL: —";
            document.getElementById("sl-sid-state").textContent = "TEMPORAL_LEAD_ONLY";
            document.getElementById("sl-hyp-inv").textContent = "—";
            document.getElementById("sl-hyp-ben").textContent = "—";
            document.getElementById("sl-step-count").textContent = "0 steps";
            if (listBox) listBox.innerHTML = `<div class="text-xs text-slate-500">Upload multi-source Windows & NTFS logs or run a demo dataset.</div>`;
        } else {
            document.getElementById("sl-badge").textContent = `${br.braid_id} · Δλ_max=${Number(br.max_delta_lambda).toFixed(3)} · p_min=${Number(br.min_conformal_p).toFixed(4)}`;
            document.getElementById("sl-title").textContent = br.braid_title;
            document.getElementById("sl-mdl-bits").textContent = `MDL: ${br.mdl_raw_bits}→${br.mdl_compressed_bits} bits (${br.mdl_compression_ratio}x)`;
            const sidEl = document.getElementById("sl-sid-state");
            sidEl.textContent = br.attribution_state;
            sidEl.className = br.sid_verified
                ? "px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-500/35 text-emerald-300"
                : "px-2.5 py-1 rounded-lg bg-amber-500/15 border border-amber-500/30 text-amber-300";

            document.getElementById("sl-hyp-inv").textContent = br.h1_intrusion;
            document.getElementById("sl-hyp-ben").textContent = br.h0_benign;

            const steps = br.nodes || [];
            document.getElementById("sl-step-count").textContent = `${steps.length} nodes (${br.causal_arc_count} causal arcs)`;
            if (listBox) {
                listBox.innerHTML = steps.map((st, idx) => {
                    const isNtfs = (st.source || "").toLowerCase().includes("ntfs");
                    const isAlert = Number(st.conformal_p_value) <= conformalAlpha;
                    const dotCol = isAlert ? "bg-rose-400" : (isNtfs ? "bg-emerald-400" : "bg-cyan-400");
                    const srcBadge = isNtfs
                        ? `<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[10px]">NTFS</span>`
                        : `<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[10px]">WINDOWS</span>`;
                    const deltaTag = idx === 0
                        ? `<span class="font-mono text-[10px] text-slate-400">T+0.0s</span>`
                        : `<span class="font-mono text-[10px] px-2 py-0.5 rounded bg-violet-500/15 text-violet-300">+${st.delta_seconds ?? 0}s</span>`;
                    return `
                        <div class="flex items-start gap-3 p-3.5 rounded-xl bg-obsidian/80 border border-slate-800/90 hover:border-cyan-500/40 transition">
                            <span class="w-2.5 h-2.5 rounded-full mt-1.5 ${dotCol}"></span>
                            <div class="flex-1 min-w-0">
                                <div class="flex items-center justify-between flex-wrap gap-2">
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <span class="font-mono text-[11px] text-slate-300">${escapeHtml((st.timestamp || "").slice(0, 19).replace("T", " "))}</span>
                                        ${deltaTag}
                                        ${srcBadge}
                                        <span class="font-mono text-[10px] text-amber-300">p=${Number(st.conformal_p_value || 1.0).toFixed(4)}</span>
                                    </div>
                                    <span class="font-mono text-[10px] text-slate-500">${escapeHtml(st.evidence_id)}</span>
                                </div>
                                <div class="mt-1.5 text-xs">
                                    <span class="font-semibold text-white">${escapeHtml(st.event_type)}</span>
                                    <span class="text-slate-400"> · ${escapeHtml(st.artifact_label)}</span>
                                </div>
                            </div>
                        </div>
                    `;
                }).join("");
            }

            const proofBtn = document.getElementById("btn-open-selected-proof");
            if (proofBtn) proofBtn.onclick = () => openBraidProofDrawer(br);
        }

        const links = currentCase.causal_links || [];
        document.getElementById("bridges-count-badge").textContent = `${links.length} causal links (Δλ ≥ 0.05)`;
        if (bridgesBody) {
            bridgesBody.innerHTML = links.slice(0, 35).map(lk => `
                <tr class="hover:bg-cyan-500/5">
                    <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(lk.link_id)}</td>
                    <td class="py-2.5 px-4 font-mono text-[11px] text-slate-300">${lk.dt_seconds >= 0 ? "+" : ""}${lk.dt_seconds}s</td>
                    <td class="py-2.5 px-4 text-slate-200">${escapeHtml(lk.win_role)} → ${escapeHtml(lk.ntfs_role)}</td>
                    <td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded-full ${lk.sid_verified ? "bg-emerald-500/15 text-emerald-300" : "bg-amber-500/15 text-amber-300"} font-mono text-[10px]">${escapeHtml(lk.attribution_status)}</span></td>
                    <td class="py-2.5 px-4 font-mono text-emerald-300 font-semibold">${Number(lk.delta_lambda).toFixed(3)}</td>
                </tr>
            `).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">No positive asymmetric Hawkes causal links retained.</td></tr>`;
        }
    }

    // --------------------------------------------------------
    // 6. EVIDENCE LEDGER TABLE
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
                <td class="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHtml((r.timestamp || "").slice(0, 19).replace("T", " "))}</td>
                <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml((r.evidence_id || "").slice(0, 18))}</td>
                <td class="py-2.5 px-4 text-slate-300">${escapeHtml(r.source)}</td>
                <td class="py-2.5 px-4">
                    <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                    <div class="font-mono text-[10px] text-slate-500">${escapeHtml(r.forensic_role)}</div>
                </td>
                <td class="py-2.5 px-4 font-mono ${Number(r.delta_lambda) > 0.05 ? "text-cyan-300" : "text-slate-500"}">${Number(r.delta_lambda || 0).toFixed(3)}</td>
                <td class="py-2.5 px-4 font-mono ${Number(r.conformal_p_value) <= conformalAlpha ? "text-rose-300 font-semibold" : "text-slate-300"}">${Number(r.conformal_p_value || 1.0).toFixed(4)}</td>
                <td class="py-2.5 px-4">${severityBadge(r.severity)}</td>
            </tr>
        `).join("") || `<tr><td colspan="7" class="py-8 text-center text-slate-500">No records match filter.</td></tr>`;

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
    // 7. CONFORMAL & CXAI TRIAGE VIEW
    // --------------------------------------------------------
    function renderAnomalyTable() {
        const tbody = document.getElementById("anomaly-table-body");
        const slider = document.getElementById("anomaly-slider");
        if (!tbody || !slider || !currentCase) return;

        const thresh = parseFloat(slider.value);
        document.getElementById("anomaly-slider-value").textContent = thresh.toFixed(2);

        const flagged = (currentCase.records_preview || [])
            .filter(r => Math.max(Number(r.nonconformity_score || 0), Number(r.anomaly_score || 0)) >= thresh)
            .sort((a, b) => Number(b.nonconformity_score || 0) - Number(a.nonconformity_score || 0));

        document.getElementById("anomaly-threshold-count").textContent = `${flagged.length} active alerts`;

        tbody.innerHTML = flagged.slice(0, 100).map(r => {
            const nonc = Number(r.nonconformity_score || r.anomaly_score || 0);
            const pct = Math.min(100, Math.round(nonc * 100));
            const state = triageStates[r.evidence_id] || "Open";
            const stateBadge = state === "Isolated"
                ? `<span class="px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-mono text-[10px]">Isolated</span>`
                : state === "Acknowledged"
                    ? `<span class="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono text-[10px]">Acknowledged</span>`
                    : `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/35 font-mono text-[10px]">Pending</span>`;

            return `
                <tr data-eid="${escapeHtml(r.evidence_id)}" class="anom-row hover:bg-slate-800/40 transition cursor-pointer">
                    <td class="py-3 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml((r.evidence_id || "").slice(0, 18))}</td>
                    <td class="py-3 px-4">
                        <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                        <div class="font-mono text-[10px] text-slate-400">${escapeHtml(r.forensic_role)}</div>
                    </td>
                    <td class="py-3 px-4 min-w-[150px]">
                        <div class="flex items-center gap-2">
                            <div class="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
                                <div class="h-full bg-gradient-to-r from-cyan-400 via-amber-400 to-rose-500" style="width:${pct}%"></div>
                            </div>
                            <span class="font-mono text-[11px] text-slate-200 w-10 text-right">${pct}%</span>
                        </div>
                    </td>
                    <td class="py-3 px-4 font-mono text-rose-300">${Number(r.conformal_p_value || 1.0).toFixed(4)}</td>
                    <td class="py-3 px-4">${stateBadge}</td>
                    <td class="py-3 px-4 text-right space-x-1.5 whitespace-nowrap">
                        <button type="button" data-action="Isolated" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/35 text-rose-300 text-[11px] font-medium cursor-pointer">Isolate</button>
                        <button type="button" data-action="Acknowledged" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-300 text-[11px] font-medium cursor-pointer">Acknowledge</button>
                    </td>
                </tr>
            `;
        }).join("") || `<tr><td colspan="6" class="py-8 text-center text-slate-500">No records exceed cutoff ${thresh.toFixed(2)}.</td></tr>`;

        tbody.querySelectorAll(".triage-btn").forEach(btn => {
            btn.addEventListener("click", (e) => {
                e.stopPropagation();
                triageStates[btn.getAttribute("data-id")] = btn.getAttribute("data-action");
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
    // 8. DUAL-HYPOTHESIS FORENSIC PROOF & XAI DRAWER
    // --------------------------------------------------------
    const drawer = document.getElementById("detail-drawer");
    function openDrawer(badge, title, htmlBody) {
        document.getElementById("drawer-badge").textContent = badge;
        document.getElementById("drawer-title").textContent = title;
        document.getElementById("drawer-body").innerHTML = htmlBody;
        drawer.classList.remove("hidden");
    }
    function closeDrawer() { drawer.classList.add("hidden"); }
    document.getElementById("drawer-close")?.addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop")?.addEventListener("click", closeDrawer);

    function openBraidProofDrawer(braid) {
        const checksHtml = (braid.verification_checks || []).map(c => `
            <li class="p-2.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">• ${escapeHtml(c)}</li>
        `).join("");

        openDrawer(`FORENSIC PROOF · ${braid.braid_id}`, braid.braid_title, `
            <div class="grid grid-cols-2 gap-2.5 font-mono">
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">MIN CONFORMAL p-VALUE</div>
                    <div class="text-rose-300 font-bold text-sm mt-0.5">p = ${Number(braid.min_conformal_p).toFixed(5)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">MAX CAUSAL LIFT &Delta;&lambda;</div>
                    <div class="text-cyan-300 font-bold text-sm mt-0.5">${Number(braid.max_delta_lambda).toFixed(4)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">MDL COMPRESSION</div>
                    <div class="text-violet-300 mt-0.5">${braid.mdl_raw_bits} → ${braid.mdl_compressed_bits} bits (${braid.mdl_compression_ratio}x)</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">ATTRIBUTION GUARD</div>
                    <div class="${braid.sid_verified ? "text-emerald-300" : "text-amber-300"} mt-0.5">${escapeHtml(braid.attribution_state)}</div>
                </div>
            </div>

            <div class="p-3 rounded-xl bg-slate-900/90 border border-slate-800 font-mono">
                <div class="text-[10px] text-slate-500">SOURCE SHA-256 PROVENANCE DIGEST</div>
                <div class="text-cyan-300 text-[11px] break-all mt-1">${escapeHtml(braid.sha256_root)}</div>
            </div>

            <div class="grid grid-cols-1 gap-3">
                <div class="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30">
                    <div class="font-mono text-[10px] text-rose-300 uppercase mb-1">H1 · Targeted Intrusion Lead Hypothesis</div>
                    <div class="text-slate-200 leading-relaxed">${escapeHtml(braid.h1_intrusion)}</div>
                </div>
                <div class="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30">
                    <div class="font-mono text-[10px] text-emerald-300 uppercase mb-1">H0 · Benign System Noise Alternative</div>
                    <div class="text-slate-200 leading-relaxed">${escapeHtml(braid.h0_benign)}</div>
                </div>
            </div>

            <div class="space-y-2">
                <div class="font-mono text-[10px] text-slate-400 uppercase">Verification Audit Checklist</div>
                <ul class="space-y-1.5">${checksHtml}</ul>
            </div>
        `);
    }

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

        openDrawer("RECORD PROVENANCE & XAI", rec.event_type, `
            <div class="grid grid-cols-2 gap-2.5 font-mono">
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">EVIDENCE ID</div>
                    <div class="text-cyan-300 break-all mt-0.5">${escapeHtml(rec.evidence_id)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">CONFORMAL p_i / &Delta;&lambda;</div>
                    <div class="text-rose-300 mt-0.5">p=${Number(rec.conformal_p_value || 1).toFixed(4)} · Δλ=${Number(rec.delta_lambda || 0).toFixed(3)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">TIMESTAMP (UTC)</div>
                    <div class="text-slate-200 mt-0.5">${escapeHtml(rec.timestamp)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500">MITRE TACTIC</div>
                    <div class="text-violet-300 mt-0.5">${escapeHtml(rec.mitre_tactic)}</div>
                </div>
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-1.5">
                <div class="text-[10px] text-slate-400 font-mono">DESCRIPTION / FILE PATH</div>
                <div class="text-slate-200">${escapeHtml(rec.description || "N/A")}</div>
                ${rec.filename ? `<div class="font-mono text-[11px] text-emerald-300">${escapeHtml(rec.filename)}</div>` : ""}
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-2.5">
                <div class="text-[10px] text-cyan-400 font-mono">CXAI-3.0 ATTRIBUTION</div>
                ${driversHtml}
                ${rec.counterfactual_hint ? `<div class="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-200 mt-2">${escapeHtml(rec.counterfactual_hint)}</div>` : ""}
            </div>
        `);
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
                <input type="text" id="drawer-copilot-q" placeholder="Ask about causal braids, Event 4616, conformal alerts..." class="flex-1 px-3 py-2 rounded-xl bg-obsidian border border-slate-700 focus:border-cyan-500 text-xs text-white outline-none">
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

    document.getElementById("btn-open-proof-top")?.addEventListener("click", () => {
        const braids = currentCase?.mdl_braids || [];
        if (braids[selectedBraidIdx]) openBraidProofDrawer(braids[selectedBraidIdx]);
        else if (braids[0]) openBraidProofDrawer(braids[0]);
    });
    document.getElementById("btn-open-copilot")?.addEventListener("click", openCopilotDrawer);

    // --------------------------------------------------------
    // 9. INGESTION MODAL & REPEAT-UPLOAD SAFE SCANNING
    // --------------------------------------------------------
    const ingestModal = document.getElementById("ingest-modal");
    function openIngest() {
        const errBox = document.getElementById("ingest-error");
        if (errBox) { errBox.textContent = ""; errBox.classList.add("hidden"); }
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

        fill.style.width = "8%";
        bar.classList.remove("hidden");
        const stages = [
            [25, "Normalizing schemas & checking epoch=1 placeholders..."],
            [52, "Computing Asymmetric Hawkes Δλ excitation..."],
            [78, "Calibrating Split-Conformal p-values (CXAI-3.0)..."],
            [92, "Compressing MDL Causal Braids..."]
        ];
        let step = 0;
        const timer = setInterval(() => {
            if (step < stages.length) {
                fill.style.width = stages[step][0] + "%";
                stage.textContent = stages[step][1];
                pct.textContent = stages[step][0] + "%";
                step++;
            }
        }, 280);

        try {
            const opts = { method: "POST", cache: "no-store" };
            if (formData) opts.body = formData;
            const res = await fetch(url, opts);
            const rawText = await res.text();
            let data = null;
            try {
                data = JSON.parse(rawText);
            } catch (_e) {
                data = { error: `Invalid server response (HTTP ${res.status}).` };
            }
            clearInterval(timer);

            if (!res.ok || !data || data.error || typeof data.total_records !== "number") {
                bar.classList.add("hidden");
                showAlert((data && data.error) ? data.error : `Scan failed (HTTP ${res.status}).`, true);
                return;
            }

            fill.style.width = "100%";
            stage.textContent = "Analysis complete.";
            pct.textContent = "100%";
            hydrateCase(data);
            showAlert(`Processed ${data.total_records} records from ${data.dataset_name || "uploaded file"}.`, false);
            setTimeout(() => bar.classList.add("hidden"), 600);
        } catch (err) {
            clearInterval(timer);
            bar.classList.add("hidden");
            showAlert(`Connection failed: ${err?.message || "Server unreachable"}`, true);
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
        fileInput.value = "";
        await executeScan("/api/analyze", fd);
    });

    if (currentCase) hydrateCase(currentCase);
    else executeScan("/api/analyze-sample");
    const hash = (window.location.hash || "").toLowerCase();
    if (hash === "#storyline" || hash === "#storyline-proof") {
        switchView("storyline");
        if (hash === "#storyline-proof" && currentCase?.mdl_braids?.length) {
            openBraidProofDrawer(currentCase.mdl_braids[0]);
        }
    } else {
        switchView(window.__INITIAL_SECTION__ || "overview");
    }
})();
