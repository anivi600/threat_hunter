// Frontend controller for the Threat Hunter forensic console

const PAGE_LIMIT = 15;

const state = {
    page: 1,
    total: 0,
    search: "",
    proto: "",
    captureStart: 0,
    attackers: new Set(),
    selectedAttacker: null,
    findings: [],
    timeline: null,
};

const SEV_RANK = { HIGH: 3, MEDIUM: 2, LOW: 1 };
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

// MITRE ATT&CK mapping for the detection rules in threat_hunter_demo.py
const TECHNIQUES = {
    "SSH Brute-force":  { id: "T1110.001", name: "Password Guessing" },
    "Port Scan":        { id: "T1046",     name: "Network Service Discovery" },
    "SNMP Enumeration": { id: "T1602.001", name: "SNMP (MIB Dump)" },
};

const PORT_NAMES = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
                     123: "NTP", 161: "SNMP", 443: "HTTPS", 445: "SMB", 3389: "RDP" };

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[c]);
}

const fmtInt = n => Number(n || 0).toLocaleString();
const fmtRel = ts => (ts - state.captureStart).toFixed(3);
const icon = (name, cls = "") => `<svg class="${cls}"><use href="#i-${name}"/></svg>`;

// Pale sage panel: circular icon, short serif heading, one line of context
function emptyState(title, text, ico = "inbox") {
    return `<div class="empty-state"><span class="empty-icon">${icon(ico)}</span>` +
           `<div class="empty-title">${esc(title)}</div>` +
           (text ? `<p class="empty-text">${esc(text)}</p>` : "") + `</div>`;
}

function fmtBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

// All absolute timestamps render as UTC: 2026-10-28 14:03:22.417Z
function fmtClock(date) {
    return date.toISOString().replace("T", " ");
}

function fmtDateTime(epochSeconds) {
    return fmtClock(new Date(epochSeconds * 1000));
}

// Packet timestamps: real epoch (live captures) as UTC, simulated offsets as +seconds
const fmtTs = ts => ts > 1e9 ? fmtDateTime(ts) : `+${fmtRel(ts)}s`;

const sevLabel = s => String(s || "").charAt(0) + String(s || "").slice(1).toLowerCase();

// Numbers count up the first time they are shown, then update in place
function countUp(el, value) {
    const target = Number(value) || 0;
    if (el.dataset.counted || reducedMotion() || target === 0) {
        el.textContent = fmtInt(target);
        el.dataset.counted = "1";
        return;
    }
    el.dataset.counted = "1";
    const t0 = performance.now(), dur = 900;
    const step = now => {
        const p = Math.min(1, (now - t0) / dur);
        el.textContent = fmtInt(Math.round(target * (1 - Math.pow(1 - p, 3))));
        if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
}

function sourceBadge(source) {
    if (source.mode === "live") return `<span class="src-badge live">Live</span>`;
    if (source.mode === "pcap") return `<span class="mono" title="${esc(source.label)}">${esc(source.label)}</span>`;
    return `<span class="src-badge sim" title="Simulated capture — not live network data">Simulation</span>`;
}

async function api(path, options = {}) {
    const res = await fetch(path, {
        headers: { "Content-Type": "application/json" },
        ...options,
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON body */ }
    if (!res.ok) {
        throw new Error((data && data.message) || `${res.status} ${res.statusText}`);
    }
    return data;
}

// ----------------------------------------------------------------------------
// FEEDBACK: activity log + toasts
// ----------------------------------------------------------------------------

function log(msg, level = "info") {
    const list = $("#activity-log");
    $(".empty-log", list)?.parentElement.remove();
    const li = document.createElement("li");
    li.className = level;
    li.innerHTML = `<time>${fmtClock(new Date())}</time><span class="lv"></span><span>${esc(msg)}</span>`;
    list.prepend(li);
}

function resetLog() {
    $("#activity-log").innerHTML = `<li><span class="empty-log">No actions run since this page loaded. Verify, export and re-ingest are logged here.</span></li>`;
}

function toast(title, body = "", level = "info") {
    const el = document.createElement("div");
    el.className = `toast ${level}`;
    const ico = level === "ok" ? "check" : level === "err" ? "detect" : "shield";
    el.innerHTML = `${icon(ico, "t-icon")}<div><div class="t-title">${esc(title)}</div>` +
                   (body ? `<div class="t-body">${esc(body)}</div>` : "") + `</div>`;
    $("#toasts").append(el);
    setTimeout(() => {
        el.classList.add("leaving");
        setTimeout(() => el.remove(), 200);
    }, 4200);
}

async function withBusy(action, fn) {
    const buttons = $$(`[data-action="${action}"]`);
    buttons.forEach(b => b.classList.add("is-busy"));
    try {
        return await fn();
    } finally {
        buttons.forEach(b => b.classList.remove("is-busy"));
    }
}

// ----------------------------------------------------------------------------
// DATA LOADING
// ----------------------------------------------------------------------------

async function refreshAll() {
    document.body.classList.add("is-loading");
    try {
        await loadStatus();
        await Promise.all([loadFindings(), loadStats(), loadTimeline(),
                           loadLedger().catch(err => log(`Ledger status unavailable: ${err.message}`, "err")),
                           loadAttack().catch(err => log(`ATT&CK mapping unavailable: ${err.message}`, "err"))]);
        document.body.classList.remove("is-loading");
        renderTimeline(state.timeline, true);
        renderTopFinding();
        await loadPackets(state.page);
        $("#load-error").hidden = true;
    } catch (err) {
        log(`Failed to load capture: ${err.message}`, "err");
        $("#load-error-msg").textContent = `${err.message}. Check that web_ui/app.py is running, then try again.`;
        $("#load-error").hidden = false;
        toast("Could not reach the analysis server", err.message, "err");
    } finally {
        document.body.classList.remove("is-loading");
    }
}

async function loadStatus() {
    const s = await api("/api/status");
    state.captureStart = s.capture_start || 0;
    state.packetCount = s.packet_count || 0;

    const duration = s.capture_end != null ? (s.capture_end - s.capture_start) : 0;
    $("#capture-sub").textContent =
        `${fmtInt(s.packet_count)} packets over ${duration.toFixed(1)}s · ingested ${fmtDateTime(s.db_modified)}`;

    const source = s.source || { mode: "simulated", label: "Simulated capture" };
    $("#meta-source").innerHTML = sourceBadge(source);
    $("#meta-source").title = source.sha256 ? `${source.file}\nSHA-256 ${source.sha256}` : source.label;
    $("#crumb-source").innerHTML = source.mode === "live"
        ? `${esc(source.label)} ${sourceBadge(source)}`
        : source.mode === "pcap" ? esc(source.label) : `Lab capture ${sourceBadge(source)}`;

    countUp($("#kpi-packets"), s.packet_count);
    $("#kpi-packets-foot").textContent = `${duration.toFixed(1)}s capture window`;
    countUp($("#kpi-hosts"), s.host_count);
    $("#nav-packets").textContent = fmtInt(s.packet_count);

    renderIntegrity(s.integrity_pass, s.tampered_count);
    $("#ev-records").textContent = `${fmtInt(s.packet_count + s.finding_count)}`;

    $("#ev-size").textContent = s.export_exists ? fmtBytes(s.export_size_bytes) : "—";
    $("#ev-sealed").textContent = s.export_exists ? fmtDateTime(s.export_modified) : "Not generated";
    $("#btn-decrypt").disabled = !s.export_exists;
}

function renderIntegrity(pass, tamperedCount) {
    const chip = $("#custody-chip");
    chip.classList.toggle("ok", pass);
    chip.classList.toggle("bad", !pass);
    $("#custody-chip-text").textContent = pass ? "Custody verified" : `${tamperedCount} records altered`;

    const statusHtml = pass
        ? `<span class="status ok">${icon("check")}Verified</span>`
        : `<span class="status bad">${icon("detect")}Tampered</span>`;
    $("#kpi-integrity").innerHTML = statusHtml;
    $("#kpi-integrity-foot").textContent = pass
        ? "All signatures match"
        : `${tamperedCount} record${tamperedCount === 1 ? "" : "s"} fail HMAC check`;
    $("#ev-integrity").innerHTML = statusHtml;
}

async function loadFindings() {
    const { findings } = await api("/api/findings");
    state.attackers = new Set(findings.map(f => f.attacker));
    state.findings = findings;

    countUp($("#kpi-findings"), findings.length);
    $("#nav-detections").textContent = findings.length;

    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    const present = ["HIGH", "MEDIUM", "LOW"].filter(k => counts[k]);
    $("#kpi-findings-foot").innerHTML = findings.length
        ? present.map(k => `<span class="sev-inline sev-${k.toLowerCase()}"><i></i><b>${counts[k]}</b>${k.toLowerCase()}</span>`).join("")
        : "No rules triggered";
    $("#strip-sev").innerHTML = present
        .map(k => `<span class="pill pill-${k.toLowerCase()}"><span class="dot"></span><b>${counts[k]}</b>${k.toLowerCase()}</span>`)
        .join("");

    const tbody = $("#findings-tbody");
    if (!findings.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${emptyState("A quiet capture",
            `No detection rules fired across ${fmtInt(state.packetCount)} packets.`, "shield")}</td></tr>`;
        return;
    }

    tbody.innerHTML = findings.map(f => {
        const sev = String(f.severity || "").toLowerCase();
        const ttp = TECHNIQUES[f.attack];
        const window = f.first_seen != null
            ? `<span class="mono">${fmtTs(f.first_seen)}</span> <span class="muted">· ${(f.last_seen - f.first_seen).toFixed(1)}s</span>`
            : `<span class="muted">—</span>`;
        return `
        <tr data-attacker="${esc(f.attacker)}" class="${f.attacker === state.selectedAttacker ? "selected" : ""}">
            <td><span class="sev sev-${esc(sev)}">${esc(sevLabel(f.severity))}</span></td>
            <td><div class="det-name">${esc(f.attack)}</div><div class="det-detail">${esc(f.detail)}</div></td>
            <td>${ttp ? `<span class="ttp-pill">${ttp.id}</span><div class="ttp-name">${esc(ttp.name)}</div>` : `<span class="muted">—</span>`}</td>
            <td><span class="flow">${esc(f.attacker)}${icon("arrow")}${esc(f.target)}</span></td>
            <td class="num">${fmtInt(f.packet_count)}</td>
            <td>${window}</td>
            <td>${sigButton(f.signature)}</td>
        </tr>`;
    }).join("");
}

function sigButton(sig) {
    if (!sig) return `<span class="muted mono">unsigned</span>`;
    return `<button type="button" class="sig" data-sig="${esc(sig)}" title="Copy full signature">${esc(sig.slice(0, 12))}…${icon("copy")}</button>`;
}

async function loadStats() {
    const s = await api("/api/stats/summary");

    // Rows filter the Packets table through the existing search / protocol filter
    const maxSrc = Math.max(1, ...s.top_sources.map(r => r.count));
    $("#top-sources").innerHTML = s.top_sources.map(r => {
        const flagged = state.attackers.has(r.ip);
        return `<tr data-filter="${esc(r.ip)}" tabindex="0" title="Show packets from ${esc(r.ip)}">
            <td class="ip">${esc(r.ip)}${flagged ? `<span class="flag-dot" title="Flagged by a detection" aria-label="flagged"></span>` : ""}</td>
            <td class="bar-cell"><div class="minibar ${flagged ? "flag" : ""}"><span style="width:${(r.count / maxSrc) * 100}%"></span></div></td>
            <td class="val">${fmtInt(r.count)}</td>
        </tr>`;
    }).join("") || `<tr><td class="list-empty">No source hosts in this capture.</td></tr>`;

    const maxPort = Math.max(1, ...s.top_dports.map(r => r.count));
    $("#top-ports").innerHTML = s.top_dports.map(r => `<tr data-filter="${esc(r.port)}" tabindex="0" title="Show packets on port ${esc(r.port)}">
            <td class="ip">${esc(r.port)}/${esc(String(r.proto).toLowerCase())}<span class="port-name">${esc(PORT_NAMES[r.port] || "")}</span></td>
            <td class="bar-cell"><div class="minibar"><span style="width:${(r.count / maxPort) * 100}%"></span></div></td>
            <td class="val">${fmtInt(r.count)}</td>
        </tr>`).join("") || `<tr><td class="list-empty">No destination ports in this capture.</td></tr>`;

    const total = s.protocols.reduce((a, p) => a + p.count, 0) || 1;
    const swatches = ["var(--primary)", "var(--sage)", "var(--chart-base)"];
    const filterable = p => ["TCP", "UDP"].includes(String(p.proto).toUpperCase());
    $("#proto-mix").innerHTML = `
        <div class="proto-bar">${s.protocols.slice(0, 3).map(p => `<span style="flex:${p.count}"></span>`).join("")}</div>
        <div class="proto-rows">${s.protocols.map((p, i) => `
            <div class="proto-row"${filterable(p) ? ` data-proto-filter="${esc(String(p.proto).toUpperCase())}" data-filter tabindex="0" title="Show ${esc(p.proto)} packets"` : ""}>
                <i style="background:${swatches[Math.min(i, 2)]}"></i>${esc(p.proto)}
                <span class="val">${fmtInt(p.count)}</span>
                <span class="pct">${((p.count / total) * 100).toFixed(1)}%</span>
            </div>`).join("")}
        </div>`;
}

async function loadTimeline() {
    state.timeline = await api("/api/stats/timeline");
}

// Index range [first, last] of buckets containing flagged traffic, or null
function anomalyRange(buckets) {
    const first = buckets.findIndex(b => b.flagged > 0);
    if (first < 0) return null;
    let last = first;
    buckets.forEach((b, i) => { if (b.flagged > 0) last = i; });
    return [first, last];
}

// Path for a bar with rounded top corners
function barPath(x, yTop, w, yBottom, r) {
    const h = yBottom - yTop;
    if (h <= 0) return "";
    r = Math.max(0, Math.min(r, w / 2, h));
    return `M${x},${yBottom}V${yTop + r}Q${x},${yTop} ${x + r},${yTop}H${x + w - r}Q${x + w},${yTop} ${x + w},${yTop + r}V${yBottom}Z`;
}

function renderTimeline(t, animate = false) {
    const host = $("#timeline-chart");
    if (!t) return;
    if (!t.buckets.length) {
        host.innerHTML = emptyState("No traffic yet", "Start a live capture or re-ingest to load packets into this chart.", "activity");
        renderPacketTrend(t);
        return;
    }

    const W = Math.max(320, host.clientWidth), H = 268, padL = 36, padR = 4, padB = 28, padT = 52;
    const plotW = W - padL - padR, plotH = H - padB - padT, y0 = padT + plotH;
    const totals = t.buckets.map(b => b.baseline + b.flagged);
    const max = Math.max(1, ...totals);
    const step = niceStep(max / 4);
    const yMax = Math.ceil(max / step) * step;
    const n = t.buckets.length;
    const bw = plotW / n;
    const gap = Math.max(2, Math.min(6, bw * 0.28));
    const w = bw - gap;
    const y = v => y0 - (v / yMax) * plotH;
    const xOf = i => padL + i * bw;

    let grid = "";
    for (let v = 0; v <= yMax; v += step) {
        grid += `<line class="grid-line${v === 0 ? " zero" : ""}" x1="${padL}" x2="${W - padR}" y1="${y(v)}" y2="${y(v)}"/>` +
                `<text class="axis-text" x="${padL - 10}" y="${y(v) + 4}" text-anchor="end">${v}</text>`;
    }

    // Anomaly window: from the first to the last bucket carrying flagged traffic
    const range = anomalyRange(t.buckets);
    let band = "";
    if (range) {
        const bx = xOf(range[0]), bx2 = xOf(range[1] + 1);
        // label sits above the shaded band so it never collides with the peak callout
        band = `<rect class="band" x="${bx}" y="${padT - 20}" width="${bx2 - bx}" height="${y0 - padT + 20}"/>
            <line class="band-edge" x1="${bx}" x2="${bx}" y1="${padT - 20}" y2="${y0}"/>
            <line class="band-edge" x1="${bx2}" x2="${bx2}" y1="${padT - 20}" y2="${y0}"/>
            <text class="band-label" x="${bx}" y="${padT - 28}">Anomaly window</text>`;
    }

    let bars = "", hits = "";
    const r = Math.min(4, w / 2);
    t.buckets.forEach((b, i) => {
        const x = xOf(i) + gap / 2;
        const yBase = y(b.baseline), yTop = y(b.baseline + b.flagged);
        let g = "";
        if (b.baseline) g += `<path class="bar-base" d="${barPath(x, yBase, w, y0, b.flagged ? 0 : r)}"/>`;
        if (b.flagged) g += `<path class="bar-flag" d="${barPath(x, yTop, w, yBase, r)}"/>`;
        bars += `<g class="bucket" data-i="${i}" style="transform-origin:0 ${y0}px;animation-delay:${i * 12}ms">${g}</g>`;
        hits += `<rect class="hit" data-i="${i}" x="${xOf(i)}" y="${padT - 24}" width="${bw}" height="${y0 - padT + 24}"/>`;
    });

    const duration = t.end - t.start;
    const tickCount = W < 640 ? 4 : 6;
    let ticks = "";
    for (let k = 0; k <= tickCount; k++) {
        const x = padL + (plotW * k) / tickCount;
        ticks += `<text class="axis-text" x="${x}" y="${H - 6}" text-anchor="${k === 0 ? "start" : k === tickCount ? "end" : "middle"}">+${((duration * k) / tickCount).toFixed(0)}s</text>`;
    }

    host.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Packets over time, ${n} intervals${range ? ", anomaly window highlighted" : ""}">
        ${band}${grid}<g class="${animate && !reducedMotion() ? "bars-anim" : ""}">${bars}</g>${ticks}
        <line class="crosshair" x1="0" x2="0" y1="${padT - 24}" y2="${y0}" visibility="hidden"/>${hits}</svg>
        <div class="tooltip" hidden></div>`;

    // Peak callout: busiest interval, with the detection whose window covers it
    const peak = totals.indexOf(Math.max(...totals));
    if (t.buckets[peak].flagged > 0 || totals[peak] > 0) {
        const from = t.start + peak * t.bucket_seconds, to = from + t.bucket_seconds;
        const hits_ = state.findings.filter(f => f.first_seen != null && f.first_seen < to && f.last_seen >= from);
        const src = hits_.length === 1 ? hits_[0].attacker : null;
        const cx = xOf(peak) + bw / 2, cy = y(totals[peak]);
        const callout = document.createElement("div");
        callout.className = "peak-callout";
        callout.innerHTML = `<b>Peak ${fmtInt(totals[peak])} pkts</b>` +
            (src ? `<span class="sep"></span><span class="mono">${esc(src)}</span>` : "") +
            `<span class="sep"></span><span class="mono">+${(peak * t.bucket_seconds).toFixed(1)}s</span>`;
        host.append(callout);
        const half = callout.offsetWidth / 2;
        const left = Math.min(Math.max(cx, half), W - half);
        callout.style.left = `${left}px`;
        callout.style.top = `${cy}px`;
        callout.style.setProperty("--tip-x", `${half + (cx - left)}px`);
    }

    const svg = $("svg", host), tip = $(".tooltip", host), cross = $(".crosshair", svg);
    let hovered = null;
    svg.addEventListener("mousemove", e => {
        const hit = e.target.closest(".hit");
        if (!hit) return;
        const i = Number(hit.dataset.i), b = t.buckets[i];
        if (hovered) hovered.classList.remove("is-hover");
        hovered = $(`.bucket[data-i="${i}"]`, svg);
        hovered?.classList.add("is-hover");
        const cx = xOf(i) + bw / 2;
        cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
        const from = i * t.bucket_seconds, to = from + t.bucket_seconds;
        tip.innerHTML = `<div class="tt-title">+${from.toFixed(1)}s – +${to.toFixed(1)}s</div>
            <div class="tt-row"><i style="background:var(--chart-base)"></i>Baseline<b>${b.baseline}</b></div>
            <div class="tt-row"><i style="background:var(--danger)"></i>Flagged<b>${b.flagged}</b></div>
            <div class="tt-row tt-total">Total<b>${b.baseline + b.flagged}</b></div>`;
        tip.style.left = `${Math.min(Math.max(cx, 96), W - 96)}px`;
        tip.style.top = `${Math.max(y(b.baseline + b.flagged), padT)}px`;
        tip.hidden = false;
    });
    svg.addEventListener("mouseleave", () => {
        tip.hidden = true;
        cross.setAttribute("visibility", "hidden");
        hovered?.classList.remove("is-hover");
    });

    renderPacketTrend(t);
}

// Packets card: sparkline of packets per interval, and the anomaly-window rate vs baseline
function renderPacketTrend(t) {
    const spark = $("#kpi-packets-spark"), delta = $("#kpi-packets-delta");
    const totals = (t.buckets || []).map(b => b.baseline + b.flagged);
    if (totals.length < 2) { spark.innerHTML = ""; delta.hidden = true; return; }

    const max = Math.max(1, ...totals), W = 100, H = 28;
    const pts = totals.map((v, i) => [(i / (totals.length - 1)) * W, H - (v / max) * (H - 2) - 1]);
    const d = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join("");
    const range = anomalyRange(t.buckets);
    const flagD = range ? pts.slice(range[0], range[1] + 1).map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join("") : "";
    spark.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
        <path class="sp-line" d="${d}"/>${flagD && range[1] > range[0] ? `<path class="sp-flag" d="${flagD}"/>` : ""}</svg>`;

    // Only computable when there is traffic both before and inside the anomaly window
    delta.hidden = true;
    if (range && range[0] > 0) {
        const avg = a => a.reduce((x, y) => x + y, 0) / a.length;
        const base = avg(totals.slice(0, range[0]));
        const anom = avg(totals.slice(range[0], range[1] + 1));
        if (base > 0) {
            const pct = Math.round((anom / base - 1) * 100);
            if (pct > 0) {
                delta.textContent = `+${fmtInt(pct)}% in anomaly window`;
                delta.title = `Average packets per interval inside the anomaly window vs before it`;
                delta.hidden = false;
            }
        }
    }
}

// Overview hero: the highest-severity detection (ties broken by packet count)
function renderTopFinding() {
    const host = $("#top-finding");
    const top = [...state.findings].sort((a, b) =>
        (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || (b.packet_count || 0) - (a.packet_count || 0))[0];
    if (!top) { host.hidden = true; return; }

    const sev = String(top.severity || "").toLowerCase();
    const ttp = TECHNIQUES[top.attack];
    const meta = [
        `<div><dt>Source → Target</dt><dd class="flow">${esc(top.attacker)}${icon("arrow")}${esc(top.target)}</dd></div>`,
        top.first_seen != null
            ? `<div><dt>Time window</dt><dd class="mono">${esc(fmtTs(top.first_seen))} – ${esc(fmtTs(top.last_seen))} <span class="muted">(${(top.last_seen - top.first_seen).toFixed(1)}s)</span></dd></div>`
            : "",
        top.packet_count != null ? `<div><dt>Packets</dt><dd>${fmtInt(top.packet_count)}</dd></div>` : "",
    ].join("");

    host.className = `card hero ${sev}`;
    host.innerHTML = `
        <div>
            <div class="hero-eyebrow"><span class="label">Top finding</span><span class="sev sev-${esc(sev)}">${esc(sevLabel(top.severity))} severity</span></div>
            <div class="hero-title">${esc(top.attack)}${ttp ? `<span class="ttp-pill" title="${esc(ttp.name)}">${ttp.id}</span>` : ""}</div>
            ${top.detail ? `<p class="hero-desc">${esc(top.detail)}</p>` : ""}
            <dl class="hero-meta">${meta}</dl>
        </div>
        <button class="btn btn-ghost" type="button" id="hero-view" data-attacker="${esc(top.attacker)}">View details${icon("arrow")}</button>`;
    host.hidden = false;
}

function niceStep(raw) {
    const p = Math.pow(10, Math.floor(Math.log10(Math.max(raw, 1))));
    const m = raw / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}

async function loadPackets(page = 1) {
    state.page = page;
    const params = new URLSearchParams({ page, limit: PAGE_LIMIT, search: state.search, proto: state.proto });

    try {
        const data = await api(`/api/packets?${params}`);
        state.total = data.total;

        const pages = Math.max(1, Math.ceil(data.total / PAGE_LIMIT));
        if (page > pages) return loadPackets(pages);

        const tbody = $("#packets-tbody");
        if (!data.packets.length) {
            const what = [state.search && `“${state.search}”`, state.proto].filter(Boolean).join(" over ");
            tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">${emptyState("Nothing matches",
                `No packets match ${what || "the current filter"} in ${fmtInt(state.packetCount)} captured packets.`, "search")}</td></tr>`;
        } else {
            tbody.innerHTML = data.packets.map(p => `
                <tr class="${state.attackers.has(p.src) ? "flagged" : ""}">
                    <td class="num">${p.id}</td>
                    <td class="mono muted">${fmtTs(p.ts)}</td>
                    <td class="mono">${esc(p.src)}<span class="port">:${esc(p.sport)}</span></td>
                    <td class="mono">${esc(p.dst)}<span class="port">:${esc(p.dport)}</span></td>
                    <td>${esc(p.proto)}</td>
                    <td class="flags">${esc(p.flags || "—")}</td>
                    <td class="num">${fmtInt(p.size)}</td>
                    <td>${sigButton(p.signature)}</td>
                </tr>`).join("");
        }

        const start = data.total ? (page - 1) * PAGE_LIMIT + 1 : 0;
        const end = Math.min(page * PAGE_LIMIT, data.total);
        const filtered = state.search || state.proto;
        $("#page-info").textContent = data.total
            ? `${fmtInt(start)}–${fmtInt(end)} of ${fmtInt(data.total)}${filtered ? " matching" : ""}`
            : "0 results";
        $("#pager-pos").textContent = `${page} / ${pages}`;
        $("#btn-prev").disabled = page <= 1;
        $("#btn-next").disabled = page >= pages;
    } catch (err) {
        log(`Failed to load packets: ${err.message}`, "err");
    }
}

// ----------------------------------------------------------------------------
// FORENSIC ACTIONS
// ----------------------------------------------------------------------------

const actions = {
    async ingest() {
        log("Re-ingesting capture and re-running detection rules");
        document.body.classList.add("is-loading");
        let data;
        try {
            data = await api("/api/ingest", { method: "POST", body: "{}" });
        } catch (err) {
            document.body.classList.remove("is-loading");
            throw err;
        }
        state.selectedAttacker = null;
        setSearch("");
        const sealed = data.sealed_block != null ? `, sealed in ledger block #${data.sealed_block}` : "";
        log(`Ingested ${data.packets_parsed} packets, ${data.findings_detected} detections, all records signed${sealed}`, "ok");
        toast("Capture re-ingested", `${fmtInt(data.packets_parsed)} packets · ${data.findings_detected} detections${sealed}`, "ok");
        $("#tamper-list").hidden = true;
        resetLedgerVerify();
        await refreshAll();
    },

    async verify() {
        log("Verifying HMAC-SHA256 signatures on all records");
        const data = await api("/api/verify", { method: "POST" });
        $("#ev-verified").textContent = fmtClock(new Date());
        renderIntegrity(data.intact, data.tampered_count);
        renderTamperList(data.tampered_records);

        if (data.intact) {
            log("Verification passed: every signature matches", "ok");
            toast("Chain of custody verified", "All packet and detection signatures match.", "ok");
        } else {
            const ids = data.tampered_records.map(r => `${r.type} #${r.id}`).join(", ");
            log(`Verification failed: ${data.tampered_count} altered record(s): ${ids}`, "err");
            toast("Integrity check failed", `${data.tampered_count} record(s) no longer match their signature.`, "err");
        }
        // Also run the public-key ledger check when the capture has been sealed
        if (state.ledger && state.ledger.key_exists && state.ledger.chain_length) {
            await actions.ledgerVerify();
        }
        if (state.attack && state.attack.report.sealed) {
            await actions.attackVerify();
        }
    },

    async tamper() {
        if (!(await confirmDialog({
            title: "Modify stored evidence?",
            text: "This writes directly to forensics.db to demonstrate that HMAC and Merkle-ledger verification detect altered records. You can restore the clean capture by re-ingesting.",
            ok: "Modify evidence",
        }))) return;
        const data = await api("/api/tamper", { method: "POST" });
        log(`Tamper simulation: ${data.message}`, "err");
        await refreshAll();
        await actions.verify();
    },

    async export() {
        log("Sealing evidence export with AES-256-GCM");
        const data = await api("/api/export", { method: "POST" });
        log(`Wrote ${data.file}: ${data.plaintext_bytes} B plaintext → ${data.encrypted_bytes} B sealed`, "ok");
        toast("Evidence export sealed", `${data.file} · ${fmtBytes(data.encrypted_bytes)}`, "ok");
        await loadStatus();
    },

    async live() {
        await openLiveDialog();
    },

    async reload() {
        await refreshAll();
    },

    async decrypt() {
        log("Decrypting and authenticating evidence export");
        try {
            const data = await api("/api/decrypt");
            log(`Decrypted ${data.file}: ${data.findings_count} detections, ${data.packet_count} packets, tag valid`, "ok");
            openDecryptDialog(data);
        } catch (err) {
            log(`Decryption failed: ${err.message}`, "err");
            toast("Decryption failed", err.message, "err");
        }
    },

    // ---- Evidence ledger -------------------------------------------------
    async ledgerKeygen() {
        const d = await passphraseDialog("create", pass =>
            api("/api/ledger/keygen", { method: "POST", body: JSON.stringify({ passphrase: pass }) }));
        if (!d) return;
        log(`Ed25519 keypair created, fingerprint ${d.fingerprint.slice(0, 16)}…`, "ok");
        toast("Signing key created", "Private key saved encrypted; key is unlocked.", "ok");
        await loadLedger();
    },

    async ledgerUnlock() {
        const d = await passphraseDialog("unlock", pass =>
            api("/api/ledger/unlock", { method: "POST", body: JSON.stringify({ passphrase: pass }) }));
        if (!d) return;
        log("Ed25519 signing key unlocked", "ok");
        await loadLedger();
    },

    async ledgerLock() {
        await api("/api/ledger/lock", { method: "POST" });
        log("Signing key locked (removed from server memory)");
        await loadLedger();
    },

    async ledgerSeal() {
        log("Sealing capture: hashing records, building Merkle tree, signing root with Ed25519");
        const { block } = await api("/api/ledger/seal", { method: "POST" });
        log(`Sealed block #${block.index}: ${fmtInt(block.record_count)} records, root ${block.merkle_root.slice(0, 16)}…`, "ok");
        toast(`Sealed as block #${block.index}`, `${fmtInt(block.record_count)} records · Merkle root signed`, "ok");
        resetLedgerVerify();
        await loadLedger();
    },

    async ledgerVerify() {
        await loadLedger();
        if (!state.ledger.key_exists) {
            toast("No signing key", "Create a signing key and seal a capture first.", "err");
            return;
        }
        log("Verifying ledger: Ed25519 signatures, hash chain, Merkle root");
        const d = await api("/api/ledger/verify", { method: "POST" });
        renderLedgerVerify(d);
        if (d.ok) {
            log(`Ledger verified: ${d.blocks_checked} block(s) valid, database matches block #${d.block_index}`, "ok");
            toast("Ledger verified", "Signatures valid, chain intact, every record matches the signed root.", "ok");
        } else {
            const recs = [...d.modified, ...d.deleted, ...d.inserted].map(r => `${r.type} #${r.id}`).join(", ");
            log(`Ledger check FAILED${recs ? `: changed records ${recs}` : ""}${d.chain_errors.length ? ` · ${d.chain_errors.length} chain problem(s)` : ""}`, "err");
            toast("Ledger check failed", recs ? `Merkle tree points to: ${recs}` : d.chain_errors[0], "err");
        }
    },

    async ledgerProof() {
        const type = $("#lg-proof-type .active").dataset.type;
        const id = Math.max(1, Number($("#lg-proof-id").value) || 1);
        const d = await api(`/api/ledger/proof?type=${type}&id=${id}`);
        renderProof(d);
        log(`Merkle proof for ${type} #${id}: ${d.included ? "included in" : "does NOT match"} signed root of block #${d.block}`, d.included ? "ok" : "err");
    },

    async ledgerTamperChain() {
        if (!(await confirmDialog({
            title: "Delete a block from the chain?",
            text: "Removes one block from ledger/chain.jsonl to show that the hash chain detects a missing session. A backup is kept, and Restore chain undoes it.",
            ok: "Delete block",
        }))) return;
        const d = await api("/api/ledger/tamper-chain", { method: "POST" });
        log(`Chain tamper simulation: ${d.message}`, "err");
        await actions.ledgerVerify();
    },

    async ledgerRestoreChain() {
        const d = await api("/api/ledger/restore-chain", { method: "POST" });
        log(d.message, "ok");
        await actions.ledgerVerify();
    },

    async attackVerify() {
        log("Verifying ATT&CK report files against the SHA-256 hashes in the signed ledger block");
        const r = await api("/api/attack/verify", { method: "POST" });
        state.attack.report = r;
        renderReportStatus(r, true);
        if (r.ok) {
            log(`Report signature verified: both files match block #${r.block_index}`, "ok");
            toast("Report verified", `Navigator layer and report match the hashes signed in block #${r.block_index}.`, "ok");
        } else {
            const bad = r.files.filter(f => f.status !== "ok").map(f => `${f.file} ${f.status}`).join(", ");
            log(`Report check FAILED: ${bad || r.message}`, "err");
            toast("Report check failed", r.sealed ? bad || r.message : r.message, "err");
        }
    },

    async attackTamper() {
        if (!(await confirmDialog({
            title: "Edit the exported layer file?",
            text: "Rewrites reports/attack_navigator_layer.json to downgrade the most severe technique, the way someone might try to hide an attack in a report. Regenerate from evidence undoes it.",
            ok: "Edit layer file",
        }))) return;
        const d = await api("/api/attack/tamper", { method: "POST" });
        log(`Report tamper simulation: ${d.message}`, "err");
        await loadAttack();
        await actions.attackVerify();
    },

    async attackRegenerate() {
        const d = await api("/api/attack/regenerate", { method: "POST" });
        log(`Rebuilt report files from the evidence (layer ${short(d.hashes[state.attack.files.layer], 16)})`, "ok");
        await loadAttack();
        if (d.report.sealed) await actions.attackVerify();
    },
};

// ----------------------------------------------------------------------------
// MITRE ATT&CK  (matrix, attack timeline, kill chain, signed Navigator layer)
// ----------------------------------------------------------------------------

const sevClass = s => `sev-${String(s || "low").toLowerCase()}`;

async function loadAttack() {
    const a = await api("/api/attack");
    state.attack = a;
    $("#nav-attack").textContent = a.techniques.length;
    renderMatrix(a);
    renderAttackTimeline(a);
    renderKillChain(a.kill_chain);
    renderReportStatus(a.report, false);
    return a;
}

function renderMatrix(a) {
    $("#ak-why").hidden = true;
    $("#ak-matrix").innerHTML = a.matrix.map(t => `
        <div class="ak-col ${t.techniques.length ? "hit" : ""}">
            <a class="ak-tactic" href="${esc(t.url)}" target="_blank" rel="noopener" title="${esc(t.id)} on attack.mitre.org">
                <span class="ak-tname">${esc(t.name)}</span><span class="ak-tid">${esc(t.id)}</span>
            </a>
            ${t.techniques.length
                ? t.techniques.map(x => `
                    <button type="button" class="ak-tech ${sevClass(x.severity)}" data-tid="${esc(x.technique_id)}">
                        <span class="ak-tech-id">${esc(x.technique_id)}</span>
                        <span class="ak-tech-name">${esc(x.technique)}</span>
                        <span class="ak-tech-meta">${x.findings} finding${x.findings === 1 ? "" : "s"} · ${fmtInt(x.packets)} pkts</span>
                    </button>`).join("")
                : `<div class="ak-none">—</div>`}
        </div>`).join("");
    if (a.unmapped.length) {
        log(`${a.unmapped.length} detection(s) have no ATT&CK mapping: ${a.unmapped.map(u => u.attack).join(", ")}`, "err");
    }
}

function showTechniqueWhy(tid) {
    const evs = state.attack.events.filter(e => e.technique_id === tid);
    if (!evs.length) return;
    const e0 = evs[0];
    const box = $("#ak-why");
    const same = !box.hidden && box.dataset.tid === tid;
    $$(".ak-tech").forEach(b => b.classList.toggle("active", !same && b.dataset.tid === tid));
    if (same) { box.hidden = true; return; }
    box.dataset.tid = tid;
    box.innerHTML = `
        <div class="ak-why-head">
            <span class="ttp-pill">${esc(tid)}</span>
            <b>${esc(e0.parent ? `${e0.parent}: ${e0.technique}` : e0.technique)}</b>
            <span class="muted">· tactic ${esc(e0.tactic_name)} (${esc(e0.tactic_id)})</span>
            <a href="${esc(e0.url)}" target="_blank" rel="noopener">attack.mitre.org ↗</a>
        </div>
        <p><b>Why this mapping:</b> ${esc(e0.why)}</p>
        <ul>${evs.map(e => `<li><span class="sev ${sevClass(e.severity)}">${esc(sevLabel(e.severity))}</span>
            ${esc(e.attack)} · <span class="mono">${esc(e.attacker)} → ${esc(e.target)}</span> · ${esc(e.detail)}</li>`).join("")}</ul>`;
    box.hidden = false;
}

function renderAttackTimeline(a) {
    const host = $("#ak-timeline");
    const evs = a.events.filter(e => e.start_offset != null);
    if (!evs.length) {
        host.innerHTML = emptyState("No attack timeline", "Nothing was detected in this capture, so there are no stages to plot.", "clock");
        $("#ak-story").innerHTML = "";
        return;
    }
    const span = Math.max((a.capture_end ?? 0) - (a.capture_start ?? 0), 1e-3);
    const W = Math.max(host.clientWidth || 900, 480), labelW = 190, padR = 16;
    const rowH = 38, top = 8, axisH = 26, H = top + evs.length * rowH + axisH;
    const x = t => labelW + (t / span) * (W - labelW - padR);
    const step = niceStep(span / 8);

    let svg = `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Attack timeline">`;
    for (let t = 0; t <= span + 1e-9; t += step) {
        svg += `<line class="ak-grid" x1="${x(t)}" x2="${x(t)}" y1="${top}" y2="${H - axisH + 4}"/>
                <text class="ak-axis" x="${x(t)}" y="${H - 8}" text-anchor="middle">+${t.toFixed(step < 1 ? 1 : 0)}s</text>`;
    }
    evs.forEach((e, i) => {
        const y = top + i * rowH, cls = sevClass(e.severity);
        const x0 = x(e.start_offset), x1 = Math.max(x(e.end_offset), x0 + 3);
        svg += `<g class="ak-lane ${cls}" data-tid="${esc(e.technique_id)}">
            <title>${esc(`${e.technique_id} ${e.technique} (${e.tactic_name})\n${e.attacker} → ${e.target}\n+${e.start_offset}s → +${e.end_offset}s · ${e.packets} packets${e.rate ? ` · ${e.rate}/s` : ""}`)}</title>
            <text class="ak-lbl" x="0" y="${y + 15}">${esc(e.technique_id)} <tspan class="ak-lbl-sub">${esc(e.tactic_name)}</tspan></text>
            <text class="ak-lbl-sub" x="0" y="${y + 30}">${esc(e.attacker)}</text>
            <rect class="ak-bar" x="${x0}" y="${y + 6}" width="${x1 - x0}" height="${rowH - 14}" rx="4"/>
            ${e.ticks.map(t => `<line class="ak-tick" x1="${x(t)}" x2="${x(t)}" y1="${y + 10}" y2="${y + rowH - 12}"/>`).join("")}
        </g>`;
    });
    host.innerHTML = svg + "</svg>";

    $("#ak-story").innerHTML = evs.map((e, i) => `
        <li class="${sevClass(e.severity)}">
            <span class="ak-step">${i + 1}</span>
            <span class="mono ak-at">+${e.start_offset.toFixed(2)}s</span>
            <span class="ak-tac">${esc(e.tactic_name)}</span>
            <span><b>${esc(e.attacker)}</b> began <b>${esc(e.technique)}</b> <span class="ttp-pill">${esc(e.technique_id)}</span>
            against <span class="mono">${esc(e.target)}</span>: ${fmtInt(e.packets)} packets in ${e.duration.toFixed(1)}s${e.rate ? ` (${e.rate}/s)` : ""}</span>
        </li>`).join("");
}

function renderKillChain(chains) {
    $("#ak-killchain").innerHTML = chains.map(k => `
        <div class="ak-kc">
            <div class="ak-kc-head">Kill chain against <span class="mono">${esc(k.target)}</span>
                <span class="ak-kc-verdict ${k.in_order ? "ok" : "warn"}">${k.in_order
                    ? "follows kill-chain order (recon → access → objectives)"
                    : `out of kill-chain order · ${k.attackers.length} source${k.attackers.length === 1 ? "" : "s"}${k.attackers.length > 1 ? ", likely independent actors" : ""}`}</span>
            </div>
            <div class="ak-kc-steps">${k.steps.map((s, i) => `${i ? `<span class="ak-kc-arrow">${icon("arrow")}</span>` : ""}
                <span class="ak-kc-step"><span class="ak-kc-phase">${esc(s.phase)}</span><b>${esc(s.tactic)}</b><span class="mono">${esc(s.technique_id)} · ${esc(s.attacker)}</span></span>`).join("")}
            </div>
        </div>`).join("");
}

function renderReportStatus(r, verified) {
    const a = state.attack;
    const layer = r.files.find(f => f.file === a.files.layer) || {};
    $("#ak-count").textContent = `${a.techniques.length} technique(s), ${a.events.length} detection(s)`;
    $("#ak-layer-file").textContent = `reports/${a.files.layer}`;
    $("#ak-layer-sha").textContent = layer.sha256 ? short(layer.sha256, 24) : "missing";
    $("#ak-layer-sha").title = layer.sha256 || "";
    $("#ak-signed").innerHTML = r.sealed && layer.signed_sha256
        ? `<span class="status ok">${icon("key")}Ledger block #${esc(r.block_index)}</span>`
        : `<span class="muted">Not sealed</span>`;
    $("#ak-signed").title = r.sealed ? "" : (r.message || "");

    const box = $("#ak-result");
    if (!verified) {
        $("#ak-status").textContent = r.sealed ? "Not yet run" : "Unlock the ledger key and re-ingest to sign";
        box.hidden = true;
        return;
    }
    $("#ak-status").innerHTML = r.ok
        ? `<span class="status ok">${icon("check")}Verified</span>`
        : `<span class="status bad">${icon("detect")}${r.sealed ? "Mismatch" : "Not signed"}</span>`;
    const label = { ok: "matches signed hash", modified: "MODIFIED after signing", missing: "missing", unsealed: "no signed hash" };
    box.className = r.ok ? "tamper-list ok-box" : "tamper-list";
    box.innerHTML = r.ok
        ? `<div class="tl-title">Both report files match the SHA-256 hashes inside the Ed25519-signed block #${esc(r.block_index)}.</div>`
        : `<div class="tl-title">${esc(r.sealed ? "Report files do not match the signed block" : r.message || "Not signed")}</div>
           <ul class="tl-errors">${r.files.map(f => `<li><b>${esc(f.file)}</b>: ${esc(label[f.status] || f.status)}
                ${f.signed_sha256 ? `· signed ${esc(short(f.signed_sha256, 12))} vs file ${esc(short(f.sha256, 12))}` : ""}
                · ${f.consistent ? "matches the evidence" : "does not match the current evidence"}</li>`).join("")}</ul>
           ${r.block_valid === false && r.message ? `<ul class="tl-errors"><li>${esc(r.message)}</li></ul>` : ""}`;
    box.hidden = false;
}

// ----------------------------------------------------------------------------
// EVIDENCE LEDGER  (Merkle tree + Ed25519 + hash chain)
// ----------------------------------------------------------------------------

const short = (h, n = 12) => h ? `${h.slice(0, n)}…` : "—";

async function loadLedger() {
    const s = await api("/api/ledger/status");
    state.ledger = s;
    renderLedger(s);
    return s;
}

function renderLedger(s) {
    const show = (sel, on) => { $(sel).hidden = !on; };
    $("#lg-key").innerHTML = !s.key_exists
        ? `<span class="muted">Not created</span>`
        : s.unlocked
            ? `<span class="status ok">${icon("unlock")}Unlocked</span>`
            : `<span class="status">${icon("evidence")}Locked</span>`;
    $("#lg-fp").textContent = s.fingerprint ? short(s.fingerprint, 24) : "—";
    $("#lg-fp").title = s.fingerprint || "";

    const cur = s.sealed_block != null ? s.blocks[s.sealed_block] : null;
    $("#lg-sealed").innerHTML = cur
        ? `<span class="status ok">${icon("check")}Sealed in block #${esc(cur.index)}</span>`
        : s.sealed_session
            ? `<span class="status bad">${icon("detect")}Its block is missing from the chain</span>`
            : `<span class="muted">Not sealed</span>`;
    $("#lg-root").textContent = cur ? short(cur.merkle_root, 24) : "—";
    $("#lg-root").title = cur ? cur.merkle_root : "";

    show("#lg-btn-keygen", !s.key_exists);
    show("#lg-btn-unlock", s.key_exists && !s.unlocked);
    show("#lg-btn-seal", s.key_exists && s.unlocked);
    show("#lg-btn-lock", s.key_exists && s.unlocked);
    $("#lg-btn-restore").disabled = !s.backup_exists;
    $("#lg-hint").textContent = s.chain_error
        ? `Chain file problem: ${s.chain_error}`
        : !s.key_exists
            ? "Create the key once. The private key is written to keys/ledger_private.pem, encrypted with your passphrase. The public key is plain PEM."
            : s.unlocked
                ? "Key unlocked in server memory: every re-ingest and live capture is now sealed automatically."
                : "Unlock the key to seal captures. It stays unlocked until you lock it or restart the server.";

    $("#nav-ledger").textContent = s.chain_length;
    $("#meta-ledger").textContent = cur ? `Ed25519 · block #${cur.index}` : "Ed25519 · not sealed";
    renderChain(s.blocks, s.sealed_block);
}

function renderChain(blocks, currentPos, problemsOverride = null) {
    const host = $("#lg-chain");
    if (!blocks.length) {
        host.innerHTML = emptyState("The ledger is empty", "Create a signing key and seal a capture to write block #0.", "link");
        return;
    }
    host.innerHTML = blocks.map((b, pos) => {
        const probs = (problemsOverride && problemsOverride[pos]) || b.problems || [];
        const bad = probs.length > 0;
        const linkBroken = probs.some(p => p.includes("chain broken") || p.includes("claims index"));
        const link = pos
            ? `<div class="chain-link ${linkBroken ? "broken" : ""}" title="${linkBroken ? "prev_hash does NOT match the previous block" : "prev_hash = hash of the previous block"}">${icon("link")}</div>`
            : "";
        const created = String(b.created || "").replace("T", " ").replace("+00:00", "Z");
        return `${link}<div class="chain-block ${bad ? "bad" : ""} ${pos === currentPos ? "current" : ""}">
            <div class="cb-head"><span class="cb-idx">Block #${esc(b.index)}</span><span class="cb-tag">${bad ? "Broken" : "Valid"}</span></div>
            <div class="cb-row">Created<b>${esc(created)}</b></div>
            <div class="cb-row">Records<b>${fmtInt(b.record_count)}</b></div>
            <div class="cb-row">Merkle root<b title="${esc(b.merkle_root)}">${esc(short(b.merkle_root))}</b></div>
            <div class="cb-row">Prev hash<b title="${esc(b.prev_hash)}">${esc(short(b.prev_hash))}</b></div>
            <div class="cb-row">Block hash<b title="${esc(b.block_hash)}">${esc(short(b.block_hash))}</b></div>
            <div class="cb-row">Ed25519 sig<b title="${esc(b.signature)}">${esc(short(b.signature))}</b></div>
            ${bad ? `<div class="cb-err">${probs.map(esc).join("<br>")}</div>` : ""}
        </div>`;
    }).join("");
    host.scrollLeft = host.scrollWidth;
}

function resetLedgerVerify() {
    $("#lg-status").textContent = "Not yet run";
    $("#lg-blocks").textContent = "–";
    $("#lg-match").textContent = "–";
    $("#lg-result").hidden = true;
}

function renderLedgerVerify(d) {
    $("#lg-verified").textContent = fmtClock(new Date());
    $("#lg-blocks").textContent = fmtInt(d.blocks_checked);
    $("#lg-match").textContent = d.block_index != null ? `block #${d.block_index}` : "—";
    $("#lg-status").innerHTML = d.ok
        ? `<span class="status ok">${icon("check")}Verified</span>`
        : `<span class="status bad">${icon("detect")}Tampered</span>`;

    const box = $("#lg-result");
    if (d.ok) {
        box.className = "tamper-list ok-box";
        box.innerHTML = `<div class="tl-title">${fmtInt(d.blocks_checked)} block signature(s) valid, chain intact, every record matches the signed Merkle root.</div>`;
    } else {
        const recs = [
            ...d.modified.map(r => ({ ...r, how: "modified", proof: true })),
            ...d.deleted.map(r => ({ ...r, how: "deleted", proof: true })),
            ...d.inserted.map(r => ({ ...r, how: "inserted", proof: false })),
        ];
        box.className = "tamper-list";
        box.innerHTML =
            (recs.length ? `<div class="tl-title">Records located by the Merkle tree</div>
                <ul>${recs.map(r => `<li class="${r.proof ? "rec" : ""}" ${r.proof ? `data-proof-type="${esc(r.type)}" data-proof-id="${esc(r.id)}" title="Show Merkle proof"` : ""}>${esc(r.how)} ${esc(r.type)} #${esc(r.id)}</li>`).join("")}</ul>` : "") +
            (d.chain_errors.length ? `<div class="tl-title ${recs.length ? "tl-gap" : ""}">Chain problems</div>
                <ul class="tl-errors">${d.chain_errors.map(e => `<li>${esc(e)}</li>`).join("")}</ul>` : "");
    }
    box.hidden = false;
    if (!d.ok) {
        const chip = $("#custody-chip");
        chip.classList.remove("ok");
        chip.classList.add("bad");
        $("#custody-chip-text").textContent = "Ledger check failed";
    }
    renderChain(state.ledger.blocks, state.ledger.sealed_block, d.block_problems);
}

function renderProof(d) {
    const host = $("#lg-proof");
    if (!d.record_hash) {
        host.innerHTML = `<div class="proof-verdict bad">${esc(d.type)} #${esc(d.id)} was sealed in block #${esc(d.block)} but no longer exists in the database. It was deleted after sealing.</div>`;
        host.hidden = false;
        return;
    }
    let html = `<div class="proof-step leaf"><span class="ps-label">${esc(d.type)} #${esc(d.id)} record hash</span><span class="ps-hash">${esc(d.record_hash)}<span class="ps-sib">SHA-256 of the row as stored now (canonical JSON)</span></span></div>
        <div class="proof-step"><span class="ps-label">Leaf</span><span class="ps-hash">${esc(d.path[0])}<span class="ps-sib">= SHA-256(0x00 ‖ record hash)</span></span></div>`;
    d.proof.forEach((s, i) => {
        const order = s.side === "left" ? "sibling ‖ node" : "node ‖ sibling";
        html += `<div class="proof-step"><span class="ps-label">Level ${i + 1}</span><span class="ps-hash">${esc(d.path[i + 1])}<span class="ps-sib">= SHA-256(0x01 ‖ ${order}) · sibling ${esc(short(s.hash, 20))}</span></span></div>`;
    });
    html += `<div class="proof-step root ${d.included ? "" : "bad"}"><span class="ps-label">Signed root (block #${esc(d.block)})</span><span class="ps-hash">${esc(d.root)}<span class="ps-sib">from the Ed25519-signed block header</span></span></div>`;
    html += d.included
        ? `<div class="proof-verdict ok">INCLUDED: the record hashes up to the signed root in ${d.proof.length} step(s), so it is unchanged since sealing.</div>`
        : `<div class="proof-verdict bad">NOT INCLUDED: the computed root ${esc(short(d.path[d.path.length - 1], 16))} does not equal the signed root ${esc(short(d.root, 16))}. This record was modified after sealing.</div>`;
    host.innerHTML = html;
    host.hidden = false;
}

function showProofFor(type, id) {
    $$("#lg-proof-type button").forEach(b => b.classList.toggle("active", b.dataset.type === type));
    $("#lg-proof-id").value = id;
    withBusy("ledgerProof", () => actions.ledgerProof())
        .then(() => $("#lg-proof").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "center" }))
        .catch(err => toast("Proof failed", err.message, "err"));
}

// Resolves with submit()'s result, or null if cancelled. Errors from submit() stay in the dialog.
function passphraseDialog(mode, submit) {
    const dlg = $("#pass-dialog"), form = $("#pass-form");
    const create = mode === "create";
    $("#pass-title").textContent = create ? "Create signing key" : "Unlock signing key";
    $("#pass-sub").textContent = create
        ? "Generates an Ed25519 keypair. The private key is encrypted with this passphrase before it is written to disk."
        : "Decrypts keys/ledger_private.pem into server memory so captures can be sealed.";
    $("#pass-2-wrap").hidden = !create;
    $("#pass-2").required = create;
    $("#pass-ok").textContent = create ? "Create key" : "Unlock";
    $("#pass-1").value = "";
    $("#pass-2").value = "";
    $("#pass-error").hidden = true;
    dlg.hidden = false;
    $("#pass-1").focus();

    return new Promise(resolve => {
        const fail = msg => { $("#pass-error").textContent = msg; $("#pass-error").hidden = false; };
        const finish = value => {
            dlg.hidden = true;
            form.removeEventListener("submit", onSubmit);
            dlg.removeEventListener("click", onClick);
            dlg._cancel = null;
            resolve(value);
        };
        const onSubmit = async e => {
            e.preventDefault();
            const pass = $("#pass-1").value;
            if (!pass) return fail("Enter a passphrase.");
            if (create && pass !== $("#pass-2").value) return fail("Passphrases do not match.");
            $("#pass-ok").classList.add("is-busy");
            try {
                finish(await submit(pass));
            } catch (err) {
                fail(err.message);
            } finally {
                $("#pass-ok").classList.remove("is-busy");
            }
        };
        const onClick = e => {
            if (e.target.closest("[data-pass-cancel]") || e.target === dlg) finish(null);
        };
        form.addEventListener("submit", onSubmit);
        dlg.addEventListener("click", onClick);
        dlg._cancel = () => finish(null);
    });
}

function renderTamperList(records) {
    const box = $("#tamper-list");
    if (!records.length) { box.hidden = true; return; }
    box.innerHTML = `<div class="tl-title">Records failing verification</div>
        <ul>${records.map(r => `<li>${esc(r.type)} #${esc(r.id)}</li>`).join("")}</ul>`;
    box.hidden = false;
}

// ----------------------------------------------------------------------------
// DIALOGS
// ----------------------------------------------------------------------------

function openDialog(el) {
    el.hidden = false;
    $("button", el)?.focus();
}

function closeDialog(el) {
    el.hidden = true;
}

function openDecryptDialog(data) {
    const dlg = $("#decrypt-dialog");
    $("#dlg-sub").textContent = `${data.file} · ${data.findings_count} detections · ${fmtInt(data.packet_count)} packets · GCM tag valid`;
    $("#dlg-table").innerHTML = `
        <thead><tr><th>#</th><th>Detection</th><th>Severity</th><th>Source → Target</th><th>Signature</th></tr></thead>
        <tbody>${data.findings.map(f => `<tr>
            <td class="num">${esc(f.id)}</td>
            <td>${esc(f.attack)}</td>
            <td><span class="sev sev-${esc(String(f.severity).toLowerCase())}">${esc(f.severity)}</span></td>
            <td><span class="flow">${esc(f.attacker)}${icon("arrow")}${esc(f.target)}</span></td>
            <td><span class="mono muted">${esc((f.signature || "").slice(0, 16))}…</span></td>
        </tr>`).join("") || `<tr><td colspan="5" class="empty">Export contains no detections.</td></tr>`}</tbody>`;
    $("#dlg-json").textContent = JSON.stringify(data, null, 2);
    setDialogView("table");
    openDialog(dlg);
}

function setDialogView(view) {
    $$("#decrypt-dialog .dialog-tabs button").forEach(b => b.classList.toggle("active", b.dataset.view === view));
    $$("#decrypt-dialog [data-pane]").forEach(p => { p.hidden = p.dataset.pane !== view; });
}

function confirmDialog({ title, text, ok }) {
    const dlg = $("#confirm-dialog");
    $("#cfm-title").textContent = title;
    $("#cfm-text").textContent = text;
    $("#cfm-ok").textContent = ok;
    return new Promise(resolve => {
        const done = ok => {
            closeDialog(dlg);
            dlg.removeEventListener("click", onClick);
            resolve(ok);
        };
        const onClick = e => {
            if (e.target.closest("#cfm-ok")) done(true);
            else if (e.target.closest("[data-close]") || e.target === dlg) done(false);
        };
        dlg.addEventListener("click", onClick);
        dlg._cancel = () => done(false);
        openDialog(dlg);
        $("#cfm-ok").focus();
    });
}

// ----------------------------------------------------------------------------
// LIVE CAPTURE
// ----------------------------------------------------------------------------

const liveUI = { timer: null, interfaces: [], lastState: null, alertCount: 0 };

function setLivePane(pane) {
    $$("#live-dialog [data-live]").forEach(el => { el.hidden = el.dataset.live !== pane; });
    $("#live-dialog-box").classList.toggle("is-running", pane === "running");
}

function renderLiveFeed(s) {
    const tbody = $("#live-feed");
    const recent = s.recent || [];
    if (!recent.length) {
        tbody.innerHTML = `<tr class="feed-empty"><td colspan="7">${s.state === "capturing"
            ? `No IP packets yet after ${(s.elapsed || 0).toFixed(0)}s. Listening on ${esc(s.interface || "the selected interface")}.`
            : `No IP packets were captured on ${esc(s.interface || "this interface")}.`}</td></tr>`;
        return;
    }
    const flagged = new Set(s.flagged || []);
    const lastSeen = liveUI.lastSeq || 0;
    tbody.innerHTML = recent.map(p => `
        <tr class="${p.seq > lastSeen ? "new" : ""} ${flagged.has(p.src) ? "flagged" : ""}">
            <td class="num">${p.seq}</td>
            <td class="num">${p.t.toFixed(3)}</td>
            <td class="mono"><span class="ip-src">${esc(p.src)}</span><span class="port">:${esc(p.sport)}</span></td>
            <td class="mono">${esc(p.dst)}<span class="port">:${esc(p.dport)}</span></td>
            <td><span class="proto-badge ${esc(p.proto.toLowerCase())}">${esc(p.proto)}</span></td>
            <td class="fl">${esc(p.flags || "—")}</td>
            <td class="num">${p.size}</td>
        </tr>`).join("");
    liveUI.lastSeq = recent[0].seq;
    $("#live-feed-meta").textContent = `showing last ${recent.length} of ${fmtInt(s.packets)}`;
}

function renderLiveSpark(history) {
    const host = $("#live-spark");
    const data = history || [];
    if (data.length < 2) {
        host.innerHTML = `<svg viewBox="0 0 100 40"><text class="spark-empty" x="50" y="24" text-anchor="middle">collecting…</text></svg>`;
        $("#live-rate-peak").textContent = "";
        return;
    }
    const max = Math.max(1, ...data);
    const W = 100, H = 40;
    const pts = data.map((v, i) => [(i / (data.length - 1)) * W, H - (v / max) * (H - 2) - 1]);
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join("");
    host.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><path class="spark-line" d="${line}"/></svg>`;
    $("#live-rate-peak").textContent = `peak ${fmtInt(max)}`;
}

function renderLiveTalkers(rows) {
    const max = Math.max(1, ...(rows || []).map(r => r.count));
    $("#live-talkers").innerHTML = (rows || []).map(r => `<tr>
        <td class="ip">${esc(r.ip)}${r.flagged ? `<span class="flag-dot" title="Flagged by a detection"></span>` : ""}</td>
        <td class="bar-cell"><div class="minibar ${r.flagged ? "flag" : ""}"><span style="width:${(r.count / max) * 100}%"></span></div></td>
        <td class="val">${fmtInt(r.count)}</td>
    </tr>`).join("") || `<tr><td class="muted">No source hosts seen yet.</td></tr>`;
}

function setLiveButtons({ start = false, stop = false, view = false, cancel = "Cancel", generate = false }) {
    $("#live-start").hidden = !start;
    $("#live-stop").hidden = !stop;
    $("#live-view").hidden = !view;
    $("#live-generate").hidden = !generate;
    $("#live-cancel").textContent = cancel;
}

function isLoopback(name) {
    const i = liveUI.interfaces.find(x => x.name === name);
    const text = `${name} ${i ? i.description : ""} ${i ? i.ip : ""}`.toLowerCase();
    return text.includes("loopback") || /(^|\s)lo(\s|$)/.test(text) || text.includes("127.0.0.1");
}

function updateLiveHint() {
    const iface = $("#live-iface").value;
    $("#live-hint").innerHTML = isLoopback(iface)
        ? `Loopback selected: use <b>Generate test traffic</b> during the capture to send a port scan, SSH brute-force and SNMP sweep to 127.0.0.1 and watch the rules fire.`
        : `Duration 0 captures until you press Stop. The capture is saved to <span class="mono">captures/</span> with its SHA-256 recorded.`;
}

async function openLiveDialog() {
    const dlg = $("#live-dialog");
    openDialog(dlg);

    // Re-attach to a capture that is already running
    const current = await api("/api/live/status");
    if (["capturing", "analyzing"].includes(current.state)) {
        renderLiveStatus(current);
        startLivePolling();
        return;
    }

    setLivePane("setup");
    setLiveButtons({ start: true });
    $("#live-start").disabled = true;
    $("#live-iface").innerHTML = `<option>Loading interfaces…</option>`;

    const info = await api("/api/live/interfaces");
    if (!info.available) {
        $("#live-unavailable-msg").textContent = info.message;
        setLivePane("unavailable");
        setLiveButtons({ cancel: "Close" });
        return;
    }
    liveUI.interfaces = info.interfaces;
    $("#live-iface").innerHTML = info.interfaces.map(i =>
        `<option value="${esc(i.name)}" ${i.default ? "selected" : ""}>${esc(i.name)}${i.ip ? ` — ${esc(i.ip)}` : ""}${i.default ? " (default)" : ""}</option>`
    ).join("");
    $("#live-start").disabled = false;
    updateLiveHint();
}

async function startLiveCapture() {
    const body = {
        iface: $("#live-iface").value,
        duration: Number($("#live-duration").value) || 0,
        stream: $("#live-stream").checked,
    };
    $("#live-start").classList.add("is-busy");
    try {
        const data = await api("/api/live/start", { method: "POST", body: JSON.stringify(body) });
        liveUI.alertCount = 0;
        liveUI.lastSeq = 0;
        $("#live-alerts").innerHTML = "";
        log(`Live capture started on ${body.iface}${body.duration ? ` for ${body.duration}s` : ""}`);
        renderLiveStatus(data);
        startLivePolling();
    } catch (err) {
        toast("Could not start capture", err.message, "err");
        log(`Live capture failed to start: ${err.message}`, "err");
    } finally {
        $("#live-start").classList.remove("is-busy");
    }
}

function startLivePolling() {
    clearInterval(liveUI.timer);
    $("#btn-live").classList.add("is-live");
    liveUI.timer = setInterval(async () => {
        try {
            const s = await api("/api/live/status");
            renderLiveStatus(s);
            if (!["capturing", "analyzing"].includes(s.state)) stopLivePolling(s);
        } catch (err) {
            stopLivePolling({ state: "error", error: err.message });
        }
    }, 500);
}

async function stopLivePolling(s) {
    clearInterval(liveUI.timer);
    liveUI.timer = null;
    $("#btn-live").classList.remove("is-live");
    if (s.state === "done") {
        const r = s.result;
        log(`Live capture saved ${r.file} (${fmtInt(r.frames_captured)} frames, SHA-256 ${r.sha256.slice(0, 16)}…)`, "ok");
        if (r.sealed_block != null) log(`Live capture sealed in ledger block #${r.sealed_block}`, "ok");
        if (r.analyzed) {
            log(`Live capture analyzed: ${r.findings} detection(s), all records signed`, r.findings ? "err" : "ok");
            toast("Live capture analyzed", `${fmtInt(r.ip_packets)} packets · ${r.findings} detection(s)`, "ok");
            await refreshAll();
        } else {
            toast("No IP packets captured", "The dashboard still shows the previous capture.", "err");
        }
    } else if (s.state === "error") {
        log(`Live capture failed: ${s.error}`, "err");
        toast("Live capture failed", s.error, "err");
    }
}

function renderLiveStatus(s) {
    setLivePane("running");
    const state = s.state;
    const stateEl = $("#live-state");
    stateEl.className = `live-state ${state}`;
    $("#live-state-text").textContent = {
        capturing: "Capturing", analyzing: "Analyzing capture", done: "Capture complete", error: "Capture failed",
    }[state] || state;
    $("#live-iface-label").textContent = s.interface || "";

    $("#live-elapsed").textContent = `${(s.elapsed || 0).toFixed(1)}s`;
    $("#live-packets").textContent = fmtInt(s.frames || 0);
    $("#live-pps").textContent = fmtInt(Math.round(s.pps || 0));
    $("#live-alert-count").textContent = (s.alerts || []).length;

    const bar = $("#live-progress");
    bar.classList.toggle("indeterminate", state === "analyzing" || (state === "capturing" && !s.duration));
    $("span", bar).style.width = state === "capturing" && s.duration
        ? `${Math.min(100, (s.elapsed / s.duration) * 100)}%`
        : state === "done" ? "100%" : "";

    renderLiveFeed(s);
    renderLiveSpark(s.rate_history);
    renderLiveTalkers(s.top_sources);

    // Streamed alerts: append only the new ones so existing rows don't re-animate
    const alerts = s.alerts || [];
    const list = $("#live-alerts");
    if (!alerts.length && !list.children.length) {
        list.innerHTML = `<div class="empty-alerts"></div>`;
    }
    const emptyAlerts = $(".empty-alerts", list);
    if (emptyAlerts) {
        emptyAlerts.textContent = !s.stream
            ? "Streaming is off. Detections run once the capture ends."
            : state === "capturing"
                ? `No alerts in the first ${(s.elapsed || 0).toFixed(0)}s. Capture is running on ${s.interface || "the selected interface"}.`
                : `No alerts raised during this ${(s.elapsed || 0).toFixed(0)}s capture on ${s.interface || "the selected interface"}.`;
    }
    if (alerts.length > liveUI.alertCount) {
        $(".empty-alerts", list)?.remove();
        alerts.slice(liveUI.alertCount).forEach(a => {
            list.insertAdjacentHTML("beforeend", `<div class="live-alert">
                <time>+${a.at.toFixed(1)}s</time>
                <span class="sev sev-${esc(a.severity.toLowerCase())}">${esc(sevLabel(a.severity))}</span>
                <span><b>${esc(a.attack)}</b> <span class="muted">· ${esc(a.detail)}</span></span>
                <span class="flow">${esc(a.attacker)}${icon("arrow")}${esc(a.target)}</span>
            </div>`);
            log(`ALERT ${a.attack}: ${a.attacker} → ${a.target} (${a.detail})`, "err");
        });
        liveUI.alertCount = alerts.length;
        list.scrollTop = list.scrollHeight;
    }

    const result = $("#live-result");
    if (state === "done" && s.result) {
        const r = s.result;
        result.innerHTML = `<dl class="facts">
            <div><dt>Saved to</dt><dd>${esc(r.file)}</dd></div>
            <div><dt>SHA-256</dt><dd>${esc(r.sha256)}</dd></div>
            <div><dt>Frames / IP packets</dt><dd>${fmtInt(r.frames_captured)} / ${fmtInt(r.ip_packets)}</dd></div>
            <div><dt>Detections</dt><dd>${r.analyzed ? r.findings : "not analyzed (no IP packets)"}</dd></div>
        </dl>`;
        result.hidden = false;
    } else if (state === "error") {
        result.innerHTML = `<div class="notice"><pre class="notice-body">${esc(s.error)}</pre></div>`;
        result.hidden = false;
    } else {
        result.hidden = true;
    }

    setLiveButtons({
        stop: state === "capturing",
        view: state === "done" && s.result && s.result.analyzed,
        generate: state === "capturing" && isLoopback(s.interface),
        cancel: state === "capturing" || state === "analyzing" ? "Hide" : "Close",
    });
}

// ----------------------------------------------------------------------------
// WIRING
// ----------------------------------------------------------------------------

function setSearch(value) {
    $("#packet-search").value = value;
    state.search = value.trim();
    $("#search-clear").hidden = !value;
}

function selectAttacker(ip) {
    state.selectedAttacker = state.selectedAttacker === ip ? null : ip;
    $$("#findings-tbody tr").forEach(r => r.classList.toggle("selected", r.dataset.attacker === state.selectedAttacker));
    setSearch(state.selectedAttacker || "");
    loadPackets(1);
    if (state.selectedAttacker) $("#packets").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" });
}

async function copySig(btn) {
    const sig = btn.dataset.sig;
    try {
        await navigator.clipboard.writeText(sig);
        toast("Signature copied", `${sig.slice(0, 24)}…`, "ok");
    } catch (e) {
        toast("Copy unavailable", "Clipboard access was blocked by the browser.", "err");
    }
}

// Overview list rows reuse the Packets search / protocol filter
function applyOverviewFilter(el) {
    state.selectedAttacker = null;
    $$("#findings-tbody tr").forEach(r => r.classList.remove("selected"));
    if (el.dataset.protoFilter) {
        setSearch("");
        state.proto = el.dataset.protoFilter;
        $$("#proto-filter button").forEach(b => b.classList.toggle("active", b.dataset.proto === state.proto));
    } else {
        setSearch(el.dataset.filter);
    }
    loadPackets(1);
    $("#packets").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" });
}

// "View details" on the Top finding card: jump to that row in Detections
function showDetection(attacker) {
    const row = $(`#findings-tbody tr[data-attacker="${CSS.escape(attacker)}"]`);
    $("#detections").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" });
    if (!row) return;
    row.classList.remove("flash");
    void row.offsetWidth;
    row.classList.add("flash");
}

// Below 1024px the sidebar is an off-canvas drawer
function setDrawer(open) {
    document.body.classList.toggle("nav-open", open);
    $("#menu-btn").setAttribute("aria-expanded", String(open));
    if (open) $("#sidebar .nav-link.active, #sidebar .nav-link")?.focus();
    else if (document.activeElement?.closest?.("#sidebar")) $("#menu-btn").focus();
}

function initScrollSpy() {
    const links = $$(".nav-link");
    const observer = new IntersectionObserver(entries => {
        entries.forEach(e => {
            if (e.isIntersecting) {
                links.forEach(l => l.classList.toggle("active", l.dataset.section === e.target.id));
            }
        });
    }, { rootMargin: "-40% 0px -55% 0px" });
    $$(".section").forEach(s => observer.observe(s));
}

document.addEventListener("click", e => {
    const actionBtn = e.target.closest("[data-action]");
    if (actionBtn) {
        const name = actionBtn.dataset.action;
        withBusy(name, () => actions[name]()).catch(err => {
            log(`${name} failed: ${err.message}`, "err");
            toast("Action failed", err.message, "err");
        });
        return;
    }

    const sig = e.target.closest(".sig");
    if (sig) { e.stopPropagation(); copySig(sig); return; }

    const row = e.target.closest("#findings-tbody tr[data-attacker]");
    if (row) { selectAttacker(row.dataset.attacker); return; }

    const heroBtn = e.target.closest("#hero-view");
    if (heroBtn) { showDetection(heroBtn.dataset.attacker); return; }

    const filterRow = e.target.closest("#overview [data-filter]");
    if (filterRow) { applyOverviewFilter(filterRow); return; }

    const proofType = e.target.closest("#lg-proof-type button");
    if (proofType) {
        $$("#lg-proof-type button").forEach(b => b.classList.toggle("active", b === proofType));
        return;
    }

    const tech = e.target.closest(".ak-tech, .ak-lane");
    if (tech) { showTechniqueWhy(tech.dataset.tid); return; }

    const rec = e.target.closest("#lg-result li.rec");
    if (rec) { showProofFor(rec.dataset.proofType, rec.dataset.proofId); return; }

    const tab = e.target.closest("#decrypt-dialog .dialog-tabs button");
    if (tab) { setDialogView(tab.dataset.view); return; }

    const decryptDlg = $("#decrypt-dialog");
    if (!decryptDlg.hidden && (e.target === decryptDlg || e.target.closest("#decrypt-dialog [data-close]"))) {
        closeDialog(decryptDlg);
    }
});

document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
        if (document.body.classList.contains("nav-open")) { setDrawer(false); return; }
        const cfm = $("#confirm-dialog");
        if (!cfm.hidden && cfm._cancel) cfm._cancel();
        const pass = $("#pass-dialog");
        if (!pass.hidden && pass._cancel) pass._cancel();
        closeDialog($("#decrypt-dialog"));
        closeDialog($("#live-dialog"));
    }
    if ((e.key === "Enter" || e.key === " ") && e.target.matches?.("#overview [data-filter]")) {
        e.preventDefault();
        applyOverviewFilter(e.target);
        return;
    }
    if (e.key === "/" && document.activeElement.tagName !== "INPUT") {
        e.preventDefault();
        $("#packet-search").focus();
    }
});

document.addEventListener("DOMContentLoaded", () => {
    resetLog();

    let timer = null;
    $("#packet-search").addEventListener("input", e => {
        clearTimeout(timer);
        $("#search-clear").hidden = !e.target.value;
        timer = setTimeout(() => {
            state.search = e.target.value.trim();
            if (state.selectedAttacker && state.search !== state.selectedAttacker) {
                state.selectedAttacker = null;
                $$("#findings-tbody tr").forEach(r => r.classList.remove("selected"));
            }
            loadPackets(1);
        }, 250);
    });

    $("#search-clear").addEventListener("click", () => {
        state.selectedAttacker = null;
        $$("#findings-tbody tr").forEach(r => r.classList.remove("selected"));
        setSearch("");
        loadPackets(1);
        $("#packet-search").focus();
    });

    $("#proto-filter").addEventListener("click", e => {
        const btn = e.target.closest("button");
        if (!btn) return;
        $$("#proto-filter button").forEach(b => b.classList.toggle("active", b === btn));
        state.proto = btn.dataset.proto;
        loadPackets(1);
    });

    $("#live-start").addEventListener("click", startLiveCapture);
    $("#live-stop").addEventListener("click", () => api("/api/live/stop", { method: "POST" }).catch(() => {}));
    $("#live-view").addEventListener("click", () => {
        closeDialog($("#live-dialog"));
        $("#overview").scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth" });
    });
    $("#live-generate").addEventListener("click", async () => {
        try {
            await api("/api/live/generate", { method: "POST" });
            log("Sending test attack patterns to 127.0.0.1 (loopback only)");
        } catch (err) {
            toast("Could not generate traffic", err.message, "err");
        }
    });
    $("#live-iface").addEventListener("change", updateLiveHint);
    $("#live-dialog").addEventListener("click", e => {
        if (e.target.closest("[data-live-close]") || e.target === e.currentTarget) closeDialog(e.currentTarget);
    });

    $("#menu-btn").addEventListener("click", () => setDrawer(true));
    $("#drawer-close").addEventListener("click", () => setDrawer(false));
    $("#scrim").addEventListener("click", () => setDrawer(false));
    $$("#sidebar .nav-link").forEach(a => a.addEventListener("click", () => setDrawer(false)));
    matchMedia("(min-width: 1025px)").addEventListener("change", e => { if (e.matches) setDrawer(false); });

    $("#btn-prev").addEventListener("click", () => loadPackets(state.page - 1));
    $("#btn-next").addEventListener("click", () => loadPackets(state.page + 1));
    $("#log-clear").addEventListener("click", resetLog);

    initScrollSpy();

    // The chart is drawn at real pixel size, so redraw it (without animation) on resize
    let resizeTimer = null;
    window.addEventListener("resize", () => {
        clearTimeout(resizeTimer);
        resizeTimer = setTimeout(() => {
            renderTimeline(state.timeline, false);
            if (state.attack) renderAttackTimeline(state.attack);
        }, 120);
    });
    refreshAll().then(() => log("Capture loaded"));

    // Resume progress tracking if a live capture is already running (e.g. after a reload)
    api("/api/live/status").then(s => {
        if (["capturing", "analyzing"].includes(s.state)) {
            liveUI.alertCount = 0;
            liveUI.lastSeq = 0;
            startLivePolling();
        }
    }).catch(() => {});

    // /#live opens the live capture dialog directly
    if (location.hash === "#live") actions.live().catch(() => {});
});


/* ================================================================ theme (light / dark) */

(function initTheme() {
    const root = document.documentElement;
    const btn = document.getElementById("theme-toggle");
    const meta = document.querySelector('meta[name="theme-color"]');
    const KEY = "th-theme";
    const media = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
    const reduceMotion = () => window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;

    const current = () => (root.getAttribute("data-theme") === "dark" ? "dark" : "light");

    function paint(theme) {
        root.setAttribute("data-theme", theme);
        if (meta) meta.setAttribute("content", theme === "dark" ? "#0D1210" : "#F7F7F2");
        if (btn) {
            const label = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
            btn.setAttribute("aria-label", label);
            btn.title = `${label} (Shift+D)`;
            btn.setAttribute("aria-pressed", theme === "dark" ? "true" : "false");
        }
    }

    function setTheme(theme, origin) {
        if (theme === current()) return;
        try { localStorage.setItem(KEY, theme); } catch (e) { /* storage unavailable */ }

        if (reduceMotion()) { paint(theme); return; }

        // Circular reveal expanding from the toggle button (Chromium / Edge / Safari 18+).
        if (document.startViewTransition) {
            const r = origin ? origin.getBoundingClientRect() : null;
            const x = r ? r.left + r.width / 2 : innerWidth - 40;
            const y = r ? r.top + r.height / 2 : 40;
            const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
            const vt = document.startViewTransition(() => paint(theme));
            vt.ready.then(() => {
                root.animate(
                    { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
                    { duration: 620, easing: "cubic-bezier(.65, 0, .35, 1)", pseudoElement: "::view-transition-new(root)" }
                );
            }).catch(() => {});
            return;
        }

        // Fallback: smooth colour cross-fade.
        root.classList.add("theme-fading");
        paint(theme);
        setTimeout(() => root.classList.remove("theme-fading"), 360);
    }

    paint(current());

    if (btn) btn.addEventListener("click", () => setTheme(current() === "dark" ? "light" : "dark", btn));

    // Shift+D toggles, unless the user is typing.
    document.addEventListener("keydown", e => {
        if (!e.shiftKey || e.ctrlKey || e.metaKey || e.altKey || e.key.toLowerCase() !== "d") return;
        const t = e.target;
        if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
        e.preventDefault();
        setTheme(current() === "dark" ? "light" : "dark", btn);
    });

    // Follow the OS setting until the user picks a theme explicitly.
    if (media) {
        const onChange = ev => {
            let saved = null;
            try { saved = localStorage.getItem(KEY); } catch (e) {}
            if (!saved) paint(ev.matches ? "dark" : "light");
        };
        media.addEventListener ? media.addEventListener("change", onChange) : media.addListener(onChange);
    }
})();
