"use strict";
/* fgverify graphical interface – single page, no external libraries. */

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (x, d = 0) => (x === null || x === undefined || Number.isNaN(x)) ? "–" : Number(x).toLocaleString("en-US", { maximumFractionDigits: d, minimumFractionDigits: d });
const pct = (x, d = 2) => (x === null || x === undefined) ? "–" : (100 * x).toFixed(d) + "%";
const store = {
  get(k) { try { return localStorage.getItem("fgv." + k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem("fgv." + k, v); } catch { /* storage unavailable */ } },
};

const TYPES = ["shadowing", "upward_redundancy", "downward_redundancy", "generalisation", "correlation"];
const LBL = {
  shadowing: "تظليل", upward_redundancy: "تكرار أعلى", downward_redundancy: "تكرار أدنى",
  generalisation: "تعميم", correlation: "ارتباط", collective: "تغطية جماعية",
};
const TCLS = { shadowing: "t-sh", upward_redundancy: "t-up", downward_redundancy: "t-down", generalisation: "t-gen", correlation: "t-cor", collective: "t-col" };
const TCOL = { shadowing: "#d93a4a", upward_redundancy: "#e8780c", downward_redundancy: "#c99700", generalisation: "#2f7de1", correlation: "#8b3fd9" };
const METHOD = { effective: "المناطق الفعّالة", pairwise: "الكشف الزوجي", atomic: "المسندات الذرية" };
const MCOL = { effective: "#4f46e5", atomic: "#0f9d9d", pairwise: "#e8780c" };
const SOURCE = { imported: "مستورد", generated: "مُولَّد", sample: "عيّنة", anonymised: "مُخفى الهوية" };
const EXPLAIN = {
  shadowing: "كل التدفقات التي تطابقها هذه القاعدة تُقرَّر قبلها بقواعد أسبق، وبعضها بإجراء مختلف. القاعدة لا تُطبَّق أبداً، ونيّة كاتبها لا تتحقق.",
  upward_redundancy: "كل التدفقات التي تطابقها هذه القاعدة تُقرَّر قبلها بقواعد أسبق وبالإجراء نفسه. يمكن حذفها دون أي تغيير في السلوك.",
  downward_redundancy: "القاعدة تُطبَّق على بعض التدفقات، لكن لو حُذفت لقرّرت القواعد اللاحقة (أو الرفض الضمني) الإجراء نفسه لكل تلك التدفقات. حذفها لا يغيّر السلوك.",
  generalisation: "توجد قاعدة أسبق محتواة كلياً داخل هذه القاعدة وبإجراء مختلف: هذه القاعدة تعمّم الأسبق. غالباً مقصود، لكنه يستحق المراجعة.",
  correlation: "توجد قاعدة أسبق تتقاطع جزئياً مع هذه القاعدة بإجراء مختلف، فالترتيب يحدد مصير التدفقات المشتركة.",
  collective: "هذه القاعدة مغطاة بالكامل، لكن لا تغطيها قاعدة أسبق واحدة منفردة؛ تغطيها مجموعة قواعد معاً. هذا النوع يفوته الكشف الزوجي (القضية 2).",
};
const REL = { covers: "تحتويها بالكامل", equal: "مطابقة لها", inside: "محتواة داخلها", partial: "تقاطع جزئي" };

const S = { datasets: [], ds: store.get("ds"), jobs: [], seen: {}, page: "home", q: {}, refresh: null, tables: {} };
const main = () => $("#main");

/* ------------------------------------------------------------------ API */
async function api(path, opt = {}) {
  const r = await fetch("/api/" + path, {
    method: opt.method || (opt.body ? "POST" : "GET"),
    headers: { "X-FGV": "1", "Content-Type": "application/json" },
    body: opt.body ? JSON.stringify(opt.body) : undefined,
  });
  let j = {};
  try { j = await r.json(); } catch { /* non-JSON */ }
  if (!r.ok) { const e = new Error(j.error || r.statusText); e.data = j; e.status = r.status; throw e; }
  return j;
}
const post = (p, b = {}) => api(p, { method: "POST", body: b });

function toast(msg, kind = "") {
  const t = document.createElement("div");
  t.className = "toast " + kind; t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), kind === "bad" ? 7000 : 4000);
}
async function guard(fn, btn) {
  if (btn) { btn.disabled = true; }
  try { return await fn(); }
  catch (e) { toast(e.message || String(e), "bad"); }
  finally { if (btn) btn.disabled = false; }
}
function confirmBox(text) {
  return new Promise(res => {
    const bg = document.createElement("div");
    bg.className = "modal-bg";
    bg.innerHTML = `<div class="modal"><p style="font-size:16px">${esc(text)}</p><div class="btns" style="justify-content:flex-start">
      <button class="btn pri" data-x="y">نعم</button><button class="btn" data-x="n">إلغاء</button></div></div>`;
    bg.addEventListener("click", e => { const x = e.target.dataset.x; if (x || e.target === bg) { bg.remove(); res(x === "y"); } });
    document.body.appendChild(bg);
  });
}

/* --------------------------------------------------------------- helpers */
const badge = (t, cls = "") => `<span class="badge ${cls}">${esc(t)}</span>`;
const lab = l => badge(LBL[l] || l, "b-" + l);
const act = a => badge(a === "accept" ? "سماح" : "رفض", "b-" + a);
function labelsCell(x) {
  if (!x) return `<span class="hint">–</span>`;
  let h = (x.labels || []).map(lab).join(" ");
  if (x.collective) h += " " + badge(LBL.collective, "b-collective");
  if (x.type_undecided) h += " " + badge("النوع غير مقرّر", "b-warn");
  if (x.downward_undecided) h += " " + badge("التكرار الأدنى غير مقرّر", "b-warn");
  if (x.status === "unresolved") h += " " + badge("غير محسوم", "b-warn");
  if (x.status === "opaque" && !h) h = badge("معتمة", "b-grey");
  return h || `<span class="hint">سليمة</span>`;
}
function flowBox(f) {
  if (!f) return "";
  const k = [["srcintf", "واجهة الدخول"], ["dstintf", "واجهة الخروج"], ["src", "المصدر"], ["dst", "الوجهة"], ["service", "الخدمة"]];
  return `<div class="flow">${k.map(([a, b]) => `<div><span class="k">${b}</span><span class="v">${esc(f[a])}</span></div>`).join("")}</div>`;
}
function mdTable(md) {
  const lines = (md || "").split("\n").filter(l => l.trim().startsWith("|"));
  const rest = (md || "").split("\n").filter(l => l.trim() && !l.trim().startsWith("|"));
  if (lines.length < 2) return md ? `<pre class="log">${esc(md)}</pre>` : "";
  const cells = l => l.trim().replace(/^\||\|$/g, "").split("|").map(c => c.trim());
  const TR = { ...LBL, All: "الكل", "Anomaly type": "نوع الشذوذ" };
  const fmtc = c => { const k = c.replace(/\*/g, ""); return esc(TR[k] ? c.replace(k, TR[k]) : c).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>"); };
  const h = cells(lines[0]).map(c => `<th>${fmtc(c)}</th>`).join("");
  const b = lines.slice(2).map(l => "<tr>" + cells(l).map((c, i) => `<td class="${i ? "n" : ""}">${fmtc(c)}</td>`).join("") + "</tr>").join("");
  return `<div class="tbl-wrap"><table class="t"><thead><tr>${h}</tr></thead><tbody>${b}</tbody></table></div>` +
    rest.map(l => `<p class="hint">${esc(l)}</p>`).join("");
}
function paged(id, rows, render, size = 100) {
  const st = S.tables[id] || (S.tables[id] = { page: 0 });
  const pages = Math.max(1, Math.ceil(rows.length / size));
  if (st.page >= pages) st.page = pages - 1;
  const slice = rows.slice(st.page * size, st.page * size + size);
  const pager = pages > 1 ? `<div class="pager">${rows.length.toLocaleString("en-US")} صف · صفحة ${st.page + 1} من ${pages}
    <button class="btn sm" data-act="page" data-t="${id}" data-d="-1" ${st.page ? "" : "disabled"}>السابق</button>
    <button class="btn sm" data-act="page" data-t="${id}" data-d="1" ${st.page < pages - 1 ? "" : "disabled"}>التالي</button></div>` :
    `<div class="pager">${rows.length.toLocaleString("en-US")} صف</div>`;
  return slice.map(render).join("") + "\u0000" + pager;
}
function tableHTML(id, head, rows, render, size) {
  const [body, pager] = paged(id, rows, render, size).split("\u0000");
  return `<div class="tbl-wrap"><table class="t"><thead><tr>${head.map(h => `<th>${h}</th>`).join("")}</tr></thead><tbody>${body ||
    `<tr><td colspan="${head.length}" class="hint" style="text-align:center;padding:24px">لا توجد صفوف</td></tr>`}</tbody></table></div>${pager}`;
}
function emptyState(icon, text, btn = "") {
  return `<div class="card empty"><div class="big">${icon}</div><p>${text}</p>${btn}</div>`;
}
const val = id => { const e = document.getElementById(id); return e ? (e.type === "checkbox" ? e.checked : e.value) : undefined; };
const nav = h => { if (location.hash === h) render(); else location.hash = h; };

async function loadDatasets() {
  S.datasets = await api("datasets");
  if (!S.datasets.find(d => d.id === S.ds)) S.ds = S.datasets[0]?.id || null;
}
function dsBar(extra = "") {
  if (!S.datasets.length) return "";
  return `<div class="dsbar"><span>📁</span><select id="dsSel" data-change="ds">${S.datasets.map(d =>
    `<option value="${esc(d.id)}" ${d.id === S.ds ? "selected" : ""}>${esc(d.name)} · ${fmt(d.summary.rules)} قاعدة</option>`).join("")}</select>${extra}</div>`;
}
function needDs() {
  if (S.ds) return false;
  main().innerHTML = topbar("لا توجد بيانات") + emptyState("📭", "ابدأ باستيراد ملف إعدادات FortiGate أو بتوليد سياسة عشوائية.",
    `<div class="btns" style="justify-content:center"><a class="btn pri" href="#/data">📥 إلى صفحة البيانات</a></div>`);
  return true;
}
const topbar = (title, right = "") => `<div class="topbar"><h1>${title}</h1>${right}</div>`;
const runningFor = ds => S.jobs.find(j => j.dataset === ds && (j.status === "running" || j.status === "queued"));

async function startDetect(ds, methods) {
  const j = await post(`datasets/${ds}/detect`, { methods: methods || ["effective", "pairwise", "atomic"] });
  S.jobs.unshift(j); drawTray();
  toast("بدأ الكشف في الخلفية…");
  return j;
}

/* ------------------------------------------------------------------- charts */
function barChart(cats, series, h = 260) {
  const W = 720, H = h, L = 46, R = 12, T = 14, B = 46;
  const max = Math.max(1, ...series.flatMap(s => s.values));
  const nice = Math.pow(10, Math.floor(Math.log10(max))); const top = Math.max(4, Math.ceil(max / nice) * nice);
  const gw = (W - L - R) / cats.length, bw = Math.min(26, (gw - 14) / series.length);
  let g = "";
  for (let i = 0; i <= 4; i++) {
    const y = T + (H - T - B) * (1 - i / 4);
    g += `<line class="gridl" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 6}" y="${y + 4}" text-anchor="end">${fmt(top * i / 4)}</text>`;
  }
  cats.forEach((c, i) => {
    const x0 = L + gw * i + (gw - bw * series.length) / 2;
    series.forEach((s, k) => {
      const v = s.values[i] || 0, bh = (H - T - B) * v / top, x = x0 + k * bw, y = H - B - bh;
      g += `<rect x="${x}" y="${y}" width="${bw - 3}" height="${bh}" rx="3" fill="${s.color}"><title>${esc(s.name)}: ${v}</title></rect>`;
      if (v) g += `<text x="${x + (bw - 3) / 2}" y="${y - 4}" text-anchor="middle" style="font-size:10.5px">${v}</text>`;
    });
    g += `<text x="${L + gw * i + gw / 2}" y="${H - B + 20}" text-anchor="middle">${esc(c)}</text>`;
  });
  g += `<line class="ax" x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}"/>`;
  const leg = series.map(s => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join("");
  return `<div class="chart"><svg viewBox="0 0 ${W} ${H}" role="img">${g}</svg><div class="legend">${leg}</div></div>`;
}
function logLine(data, ylabel, h = 300, ylog = true) {
  const W = 720, H = h, L = 64, R = 16, T = 14, B = 46;
  const pts = Object.values(data).flat();
  if (!pts.length) return `<p class="hint">لا توجد بيانات بعد.</p>`;
  const xs = pts.map(p => p.n), ys = pts.flatMap(p => [p.min, p.max]).filter(v => v > 0);
  const lx0 = Math.log10(Math.min(...xs)), lx1 = Math.log10(Math.max(...xs)) || lx0 + 1;
  const ly0 = Math.floor(Math.log10(Math.min(...ys)));
  const ly1 = Math.max(ly0 + 1, Math.ceil(Math.log10(Math.max(...ys))));
  let y0 = Math.min(...ys), y1 = Math.max(...ys);
  if (!ylog) { const pad = Math.max((y1 - y0) * 0.15, y1 * 0.05, 1); y0 = Math.max(0, y0 - pad); y1 = y1 + pad; }
  const X = n => L + (W - L - R) * (lx1 === lx0 ? 0.5 : (Math.log10(n) - lx0) / (lx1 - lx0));
  const Y = ylog ? (v => T + (H - T - B) * (1 - (Math.log10(Math.max(v, 1e-9)) - ly0) / Math.max(1, ly1 - ly0)))
                 : (v => T + (H - T - B) * (1 - (v - y0) / (y1 - y0)));
  let g = "";
  if (!ylog) for (let i = 0; i <= 4; i++) {
    const v = y0 + (y1 - y0) * i / 4, y = Y(v);
    g += `<line class="gridl" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 8}" y="${y + 4}" text-anchor="end">${fmt(v)}</text>`;
  }
  for (let e = ly0; ylog && e <= ly1; e++) {
    const y = Y(Math.pow(10, e));
    g += `<line class="gridl" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text x="${L - 8}" y="${y + 4}" text-anchor="end">${e >= 0 ? fmt(Math.pow(10, e)) : Number(Math.pow(10, e).toFixed(-e))}</text>`;
  }
  [...new Set(xs)].sort((a, b) => a - b).forEach(n => {
    g += `<line class="gridl" x1="${X(n)}" x2="${X(n)}" y1="${T}" y2="${H - B}"/><text x="${X(n)}" y="${H - B + 18}" text-anchor="middle">${fmt(n)}</text>`;
  });
  const dash = { effective: "", atomic: "8 4 2 4", pairwise: "6 4" };
  for (const [m, arr] of Object.entries(data)) {
    const c = MCOL[m] || "#555";
    if (arr.length > 1) {
      const band = arr.map(p => `${X(p.n)},${Y(p.max)}`).concat(arr.slice().reverse().map(p => `${X(p.n)},${Y(p.min)}`)).join(" ");
      g += `<polygon points="${band}" fill="${c}" opacity=".12"/>`;
    }
    g += `<polyline points="${arr.map(p => `${X(p.n)},${Y(p.median)}`).join(" ")}" fill="none" stroke="${c}" stroke-width="2.2" stroke-dasharray="${dash[m] || ""}"/>`;
    arr.forEach(p => { g += `<circle cx="${X(p.n)}" cy="${Y(p.median)}" r="3.6" fill="${c}"><title>${METHOD[m] || m} · ${p.n} قاعدة: ${p.median.toFixed(3)}</title></circle>`; });
  }
  g += `<line class="ax" x1="${L}" x2="${W - R}" y1="${H - B}" y2="${H - B}"/><line class="ax" x1="${L}" x2="${L}" y1="${T}" y2="${H - B}"/>`;
  g += `<text x="${(L + W) / 2}" y="${H - 6}" text-anchor="middle">عدد القواعد (مقياس لوغاريتمي)</text>`;
  const leg = Object.keys(data).map(m => `<span><i style="background:${MCOL[m] || "#555"}"></i>${METHOD[m] || m}</span>`).join("");
  return `<div class="chart"><div class="hint">${esc(ylabel)}</div><svg viewBox="0 0 ${W} ${H}">${g}</svg><div class="legend">${leg}<span>الخط: الوسيط · الظل: أدنى–أعلى عبر البذور</span></div></div>`;
}
function ring(rate, label) {
  const r = 46, c = 2 * Math.PI * r, v = rate ?? 0;
  const col = v >= 0.98 ? "#0f9d6b" : "#d93a4a";
  return `<div class="ring"><svg width="120" height="120" viewBox="0 0 120 120"><circle cx="60" cy="60" r="${r}" stroke="#eceef5" stroke-width="12" fill="none"/>
   <circle cx="60" cy="60" r="${r}" stroke="${col}" stroke-width="12" fill="none" stroke-dasharray="${c * v} ${c}" transform="rotate(-90 60 60)" stroke-linecap="round"/>
   <text x="60" y="66" text-anchor="middle" style="font-size:19px;font-weight:800;fill:#1d2033">${rate == null ? "–" : (100 * v).toFixed(2) + "%"}</text></svg><div>${label}</div></div>`;
}

/* -------------------------------------------------------------------- pages */
const PAGES = {};

PAGES.home = async () => {
  await loadDatasets();
  let e1 = [], e2 = [];
  try { [e1, e2] = await Promise.all([api("e1/platforms"), api("e2/runs")]); } catch { /* optional */ }
  const analysed = S.datasets.filter(d => d.detected).length;
  const steps = [
    ["1. البيانات", "استيراد ملف .conf أو توليد سياسة عشوائية", "#/data"],
    ["2. النموذج", "القواعد كما يفهمها النموذج: دقيقة أو معتمة", "#/policy"],
    ["3. الكشف", "ثلاثة كواشف: دقيقان وزوجي", "#/anomalies"],
    ["4. الأدلة", "تدفق شاهد لكل شذوذ + تتبّع تدفق", "#/evidence"],
    ["5. التجارب", "E1 على الجهاز · E2 للمقارنة", "#/e1"],
  ];
  const cards = S.datasets.map(d => {
    const a = d.anomalies;
    return `<div class="card click ds-card" data-act="opends" data-id="${esc(d.id)}">
      <div class="top"><b>${esc(d.name)}</b>${badge(SOURCE[d.source] || d.source, d.source === "generated" ? "b-ok" : d.source === "anonymised" ? "b-warn" : "")}</div>
      <div class="nums">
        <div class="num"><b>${fmt(d.summary.rules)}</b><span>القواعد</span></div>
        <div class="num amber"><b>${fmt(d.summary.opaque)}</b><span>معتمة</span></div>
        <div class="num ${a ? "red" : ""}"><b>${a ? fmt(a.rules_with_anomaly) : "–"}</b><span>بشذوذ</span></div>
        <div class="num green"><b>${a ? fmt(a.collective) : "–"}</b><span>جماعية</span></div>
      </div>
      <div class="foot">VDOM ${esc(d.vdom)} · ${d.summary.interfaces.length} واجهات · ${esc(d.created)}</div></div>`;
  }).join("");
  main().innerHTML = `
  <div class="hero">
    <h2>من ملف إعدادات FortiGate إلى تصنيف مُثبَت لشذوذات السياسة</h2>
    <p>استورد نسخة احتياطية حقيقية (.conf) أو ولّد سياسات عشوائية بتسميات مرجعية معروفة، ثم اكشف التظليل والتكرار والتعميم والارتباط والتغطية الجماعية بدقة، مع تدفق شاهد لكل نتيجة، وتحقق من النموذج على الجهاز نفسه.</p>
    <div class="steps">${steps.map(s => `<a class="step" href="${s[2]}" style="color:#fff"><b>${s[0]}</b><span>${s[1]}</span></a>`).join("")}</div>
    <div class="actions">
      <button class="btn" data-act="demo">🚀 عرض تجريبي: عيّنة + تحليل</button>
      <button class="btn" data-act="quickgen">🎲 سياسة عشوائية (300 قاعدة) + تحليل</button>
      <a class="btn" href="#/data">📥 استيراد ملف .conf</a>
    </div>
  </div>
  <div class="grid g4" style="margin-bottom:22px">
    <div class="card kpi t-pri"><div class="v">${S.datasets.length}</div><div class="l">مجموعات بيانات</div></div>
    <div class="card kpi t-col"><div class="v">${analysed}</div><div class="l">محلَّلة</div></div>
    <div class="card kpi t-gen"><div class="v">${e1.filter(p => p.summary).length} / ${e1.length}</div><div class="l">منصات E1 (مقارنة مكتملة / الكل)</div></div>
    <div class="card kpi t-cor"><div class="v">${e2.filter(r => r.complete).length}</div><div class="l">تشغيلات E2 مكتملة</div></div>
  </div>
  ${S.datasets.length ? `<div class="grid g3">${cards}</div>` :
      emptyState("✨", "لا توجد بيانات بعد. جرّب العرض التجريبي أعلاه، أو استورد ملف إعدادات جهازك.")}`;
};

PAGES.data = async () => {
  await loadDatasets();
  const rows = S.datasets;
  main().innerHTML = topbar("البيانات", `<span class="crumb">استيراد، توليد، إدارة</span>`) + `
  <div class="grid g3">
    <div class="card"><h3>📥 استيراد ملف إعدادات</h3>
      <label>الملف (show full-configuration أو نسخة احتياطية .conf)</label>
      <input type="file" id="impFile" accept=".conf,.txt,.cfg,.log">
      <label>الاسم</label><input type="text" id="impName" placeholder="مثال: FG-30G المختبر">
      <div id="vdomBox" style="display:none"><label>VDOM</label><select id="impVdom"></select></div>
      <label class="check"><input type="checkbox" id="impAnon"> إخفاء الهوية قبل الحفظ (سياسة إنتاج)</label>
      <div id="anonBox" style="display:none"><label>مفتاح الإخفاء (8 أحرف على الأقل، احتفظ به سرّاً)</label><input type="password" id="impKey" autocomplete="off">
        <p class="hint">لا يُحفظ الملف الأصلي؛ تُحفظ النسخة المُخفاة فقط، والنتائج لا تتغير بالإخفاء.</p></div>
      <label class="check"><input type="checkbox" id="impDetect" checked> تحليل فور الاستيراد</label>
      <div class="btns"><button class="btn pri" data-act="import">استيراد</button></div>
    </div>
    <div class="card"><h3>🎲 توليد سياسة عشوائية</h3>
      <div class="row"><div><label>عدد القواعد</label><input type="number" id="gRules" value="300" min="5" max="20000"></div>
        <div><label>البذرة (seed)</label><input type="number" id="gSeed" value="${Math.floor(Math.random() * 900) + 100}"></div></div>
      <div class="row"><div><label>الواجهات</label><input type="number" id="gIf" value="6" min="2" max="32"></div>
        <div><label>عمق تداخل المجموعات</label><input type="number" id="gNest" value="2" min="0" max="5"></div></div>
      <div class="row"><div><label>نسبة قواعد الشذوذ</label><input type="number" id="gGroup" value="0.5" step="0.05" min="0" max="1"></div>
        <div><label>نسبة التداخل</label><input type="number" id="gOver" value="0.4" step="0.05" min="0" max="1"></div>
        <div><label>نسبة المعتمة</label><input type="number" id="gOpq" value="0.05" step="0.01" min="0" max="1"></div></div>
      <label class="check"><input type="checkbox" id="gDetect" checked> تحليل فور التوليد</label>
      <p class="hint">كل شذوذ مزروع له تسمية مرجعية من العدّ الشامل، فتُحسب الدقة والاستدعاء تلقائياً. البذرة نفسها تعيد السياسة نفسها.</p>
      <div class="btns"><button class="btn pri" data-act="generate">توليد</button></div>
    </div>
    <div class="card"><h3>📦 عيّنة جاهزة</h3>
      <p>ملف إعدادات FortiOS صغير فيه عناوين ومجموعات متداخلة وخدمات وقواعد معتمة (FQDN، جدول زمني) وقاعدة معطّلة وقاعدة IPv6.</p>
      <div class="btns"><button class="btn" data-act="sample">تحميل العيّنة وتحليلها</button></div>
      <div class="note" style="margin-top:18px">للتجربة E1: استورد هنا ملف <b>show full-configuration</b> المصدَّر من الجهاز بعد تحميل سياسة الاختبار، ثم انتقل إلى صفحة E1.</div>
    </div>
  </div>
  <div class="card" style="margin-top:20px"><h3>مجموعات البيانات <span class="sub">${rows.length}</span></h3>
  ${tableHTML("ds", ["الاسم", "المصدر", "القواعد", "دقيقة / معتمة", "معطّلة", "VDOM", "التحليل", "أُنشئت", ""], rows, d => `
    <tr><td><b>${esc(d.name)}</b></td><td>${badge(SOURCE[d.source] || d.source)}</td><td class="n">${fmt(d.summary.rules)}</td>
    <td class="n">${fmt(d.summary.exact)} / ${fmt(d.summary.opaque)}</td><td class="n">${fmt(d.summary.disabled)}</td><td>${esc(d.vdom)}</td>
    <td>${d.detected ? badge("مُحلَّلة", "b-ok") : runningFor(d.id) ? `<span class="spin"></span>` : badge("لم تُحلَّل", "b-grey")}</td>
    <td class="n">${esc(d.created)}</td>
    <td style="white-space:nowrap"><button class="btn sm" data-act="detectds" data-id="${esc(d.id)}">تحليل</button>
      <button class="btn sm" data-act="opends" data-id="${esc(d.id)}">الشذوذات</button>
      <button class="btn sm" data-act="policyds" data-id="${esc(d.id)}">السياسة</button>
      <a class="btn sm" href="/api/datasets/${esc(d.id)}/config">تنزيل</a>
      <button class="btn sm danger" data-act="delds" data-id="${esc(d.id)}">حذف</button></td></tr>`)}
  </div>`;
  $("#impAnon").addEventListener("change", e => { $("#anonBox").style.display = e.target.checked ? "" : "none"; });
  $("#impFile").addEventListener("change", e => {
    const f = e.target.files[0];
    if (f && !$("#impName").value) $("#impName").value = f.name.replace(/\.[^.]+$/, "");
    $("#vdomBox").style.display = "none"; $("#impVdom").innerHTML = "";
  });
};

PAGES.policy = async () => {
  await loadDatasets();
  if (needDs()) return;
  const P = await api(`datasets/${S.ds}/policy`);
  const q = (S.q.pq || "").toLowerCase(), st = S.q.pst || "";
  const rows = P.rows.filter(r => (!st || r.status === st) &&
    (!q || Object.values(r).join(" ").toLowerCase().includes(q)));
  const s = P.summary;
  main().innerHTML = topbar("السياسات", dsBar()) + `
  <div class="grid g4" style="margin-bottom:18px">
    <div class="card kpi t-pri"><div class="v">${fmt(s.rules)}</div><div class="l">قواعد في النموذج</div></div>
    <div class="card kpi t-col"><div class="v">${fmt(s.exact)}</div><div class="l">دقيقة (تُنمذج تماماً)</div></div>
    <div class="card kpi t-up"><div class="v">${fmt(s.opaque)}</div><div class="l">معتمة (حدود داخلية/خارجية)</div></div>
    <div class="card kpi t-gen"><div class="v">${fmt(s.disabled + s.ipv6_only)}</div><div class="l">خارج التحليل (معطّلة / IPv6)</div></div>
  </div>
  <div class="card"><div class="toolbar">
    <input type="text" id="pq" placeholder="🔍 بحث في الاسم أو العناوين أو الخدمات…" value="${esc(S.q.pq || "")}">
    <select id="pst"><option value="">كل الحالات</option>${["exact", "opaque", "disabled", "ipv6-only"].map(x =>
      `<option value="${x}" ${st === x ? "selected" : ""}>${{ exact: "دقيقة", opaque: "معتمة", disabled: "معطّلة", "ipv6-only": "IPv6 فقط" }[x]}</option>`).join("")}</select>
    <span class="hint">الواجهات: <span class="ltr">${esc(P.interfaces.join(", "))}</span></span></div>
  ${tableHTML("pol", ["#", "ID", "الاسم", "الدخول ← الخروج", "المصدر", "الوجهة", "الخدمة", "الإجراء", "الحالة"], rows, r => `
    <tr class="${r.seq === null ? "dim" : "click"}" ${r.seq !== null ? `data-act="rule" data-id="${esc(r.policy_id)}"` : ""}>
    <td class="n">${r.seq === null ? "–" : r.seq + 1}</td><td class="n">${esc(r.policy_id)}</td><td>${esc(r.name)}</td>
    <td><span class="ltr">${esc(r.srcintf)} → ${esc(r.dstintf)}</span></td><td><span class="ltr">${esc(r.srcaddr)}</span></td>
    <td><span class="ltr">${esc(r.dstaddr)}</span></td><td><span class="ltr">${esc(r.service)}</span></td><td>${act(r.action)}</td>
    <td>${r.status === "exact" ? badge("دقيقة", "b-ok") : r.status === "opaque" ? badge("معتمة: " + r.opaque_reasons.join("، "), "b-warn") :
      badge(r.status === "disabled" ? "معطّلة" : "IPv6 فقط", "b-grey")}</td></tr>`, 150)}
  <p class="hint">انقر على قاعدة لعرض مجموعة تطابقها والأدلة. القاعدة المعتمة تعتمد على ميزة لا يمكن معرفتها من الإعدادات (FQDN، جدول زمني، مستخدمين…)، فلها حدّ داخلي مؤكَّد وحدّ خارجي محتمل.</p></div>`;
  let tm;
  $("#pq").addEventListener("input", e => { clearTimeout(tm); tm = setTimeout(() => { S.q.pq = e.target.value; S.tables.pol = { page: 0 }; render(true); }, 300); });
  $("#pst").addEventListener("change", e => { S.q.pst = e.target.value; S.tables.pol = { page: 0 }; render(true); });
};

PAGES.anomalies = async () => {
  await loadDatasets();
  if (needDs()) return;
  const ds = S.datasets.find(d => d.id === S.ds);
  const [R, J] = [await api(`datasets/${S.ds}/results`), runningFor(S.ds)];
  const M = R.methods || {};
  const has = Object.keys(M).length > 0;
  const methodsBox = `<div class="card"><h3>🔎 تشغيل الكشف <span class="sub">${R.created ? "آخر تشغيل: " + esc(R.created) : ""}</span></h3>
    <div class="row">${Object.entries(METHOD).map(([k, v]) => `<label class="check auto"><input type="checkbox" class="mchk" value="${k}" checked> ${v}${k === "pairwise" ? "" : " (دقيق)"}</label>`).join("")}
    <div class="auto"><button class="btn pri" data-act="detect" ${J ? "disabled" : ""}>${J ? `<span class="spin"></span> جارٍ الكشف…` : "تشغيل الكشف"}</button></div></div>
    <p class="hint">المسندات الذرية أبطأ بكثير على السياسات الكبيرة؛ يمكنك إلغاء تحديدها لتسريع التحليل.</p></div>`;
  if (!has) {
    main().innerHTML = topbar("الشذوذات", dsBar()) + methodsBox + (J ? `<div class="card empty"><span class="spin"></span><p>${esc(J.last || "جارٍ العمل…")}</p></div>` :
      emptyState("🔎", "لم تُحلَّل هذه المجموعة بعد. اختر الكواشف واضغط «تشغيل الكشف»."));
    return;
  }
  const eff = M.effective || M.atomic || M.pairwise;
  const c = eff.counts;
  const kpis = TYPES.map(t => `<div class="card kpi ${TCLS[t]}"><div class="v">${fmt(c[t])}</div><div class="l">${LBL[t]}</div></div>`).join("") +
    `<div class="card kpi t-col"><div class="v">${fmt(c.collective)}</div><div class="l">تغطية جماعية</div></div>`;
  const ms = Object.keys(M);
  const chart = barChart(TYPES.map(t => LBL[t]), ms.map(m => ({ name: METHOD[m], color: MCOL[m], values: TYPES.map(t => M[m].counts[t] || 0) })));
  const timing = ms.map(m => `<tr><td>${METHOD[m]}</td><td class="n">${M[m].failed ? badge("فشل: " + M[m].failed, "b-bad") : M[m].time_s.toFixed(3) + " ث"}</td>
    <td class="n">${fmt(M[m].counts.rules_with_anomaly)}</td><td class="n">${fmt(M[m].counts.unresolved)}</td><td class="n">${fmt(M[m].counts.undecided)}</td></tr>`).join("");
  let prBlock = "";
  if (R.has_truth) {
    const cell = x => x == null ? "–" : x.toFixed(3);
    prBlock = `<div class="card" style="margin-top:18px"><h3>🎯 الدقة والاستدعاء مقابل التسميات المرجعية <span class="sub">قواعد الشذوذ المزروعة فقط</span></h3>
    <div class="tbl-wrap"><table class="t"><thead><tr><th>النوع</th>${ms.map(m => `<th>${METHOD[m]} P</th><th>${METHOD[m]} R</th>`).join("")}</tr></thead><tbody>
    ${[...TYPES, "all"].map(t => `<tr><td>${t === "all" ? "<b>الكل</b>" : LBL[t]}</td>${ms.map(m => { const x = (M[m].metrics || {})[t] || {};
      return `<td class="n">${cell(x.precision)}</td><td class="n" style="${x.recall != null && x.recall < 1 ? "color:#d93a4a;font-weight:700" : ""}">${cell(x.recall)}</td>`; }).join("")}</tr>`).join("")}
    </tbody></table></div></div>`;
  }
  const notes = [];
  if (R.agreement_effective_atomic) { const a = R.agreement_effective_atomic; notes.push(`<div class="note ${a.agree === a.compared ? "ok" : "bad"}">تطابق الكاشفين الدقيقين (المناطق الفعّالة والمسندات الذرية): <b>${fmt(a.agree)} / ${fmt(a.compared)}</b> قاعدة.</div>`); }
  if (R.collective_missed_by_pairwise != null) notes.push(`<div class="note warn">قواعد مغطاة جماعياً فاتت الكشف الزوجي: <b>${fmt(R.collective_missed_by_pairwise)}</b>.</div>`);
  // rules table
  const ft = S.q.at || "", diff = S.q.adiff === "1", q = (S.q.aq || "").toLowerCase();
  const rows = R.rows.filter(r => {
    const e = r.effective || r.atomic || r.pairwise || {};
    if (ft === "any" && !(e.labels || []).length && !e.collective) return false;
    if (ft && ft !== "any" && ft !== "collective" && !(e.labels || []).includes(ft)) return false;
    if (ft === "collective" && !e.collective) return false;
    if (diff && r.pairwise && r.effective && JSON.stringify([...r.pairwise.labels].sort()) === JSON.stringify([...r.effective.labels].sort())) return false;
    if (q && !(`${r.policy_id} ${r.name}`.toLowerCase().includes(q))) return false;
    return true;
  });
  const heads = ["#", "ID", "الاسم", "الإجراء", ...ms.map(m => METHOD[m]), ...(R.has_truth ? ["المرجع"] : [])];
  main().innerHTML = topbar("الشذوذات", dsBar(`<a class="btn sm" href="/api/datasets/${esc(S.ds)}/export.csv">⬇ CSV</a>`)) + `
  <div class="grid" style="grid-template-columns:repeat(6,minmax(0,1fr));margin-bottom:18px">${kpis}</div>
  <div class="grid g2">
    <div class="card"><h3>📊 عدد الشذوذات حسب النوع والكاشف</h3>${chart}</div>
    <div class="card"><h3>⏱️ الأداء</h3><div class="tbl-wrap"><table class="t"><thead><tr><th>الكاشف</th><th>الزمن</th><th>قواعد بشذوذ</th><th>غير محسومة</th><th>غير مقرّرة</th></tr></thead><tbody>${timing}</tbody></table></div>
      ${notes.join("")}<p class="hint">${esc(ds ? ds.name : "")} · ${fmt(R.rows.length)} قاعدة · حدّ الصناديق ${fmt(R.limit)}</p></div>
  </div>
  ${prBlock}
  <div style="margin-top:18px">${methodsBox}</div>
  <div class="card" style="margin-top:18px"><h3>📋 تصنيف كل قاعدة</h3>
   <div class="toolbar"><input type="text" id="aq" placeholder="🔍 ID أو اسم" value="${esc(S.q.aq || "")}">
    <select id="at"><option value="">كل القواعد</option><option value="any" ${ft === "any" ? "selected" : ""}>بها شذوذ</option>
    ${TYPES.map(t => `<option value="${t}" ${ft === t ? "selected" : ""}>${LBL[t]}</option>`).join("")}<option value="collective" ${ft === "collective" ? "selected" : ""}>تغطية جماعية</option></select>
    ${M.pairwise && M.effective ? `<label class="check auto"><input type="checkbox" id="adiff" ${diff ? "checked" : ""}> حيث يختلف الزوجي عن الدقيق</label>` : ""}</div>
   ${tableHTML("anom", heads, rows, r => {
      const differs = r.pairwise && r.effective && JSON.stringify([...r.pairwise.labels].sort()) !== JSON.stringify([...r.effective.labels].sort());
      return `<tr class="click ${differs ? "diff" : ""}" data-act="rule" data-id="${esc(r.policy_id)}"><td class="n">${r.seq + 1}</td><td class="n">${esc(r.policy_id)}</td>
      <td>${esc(r.name)}</td><td>${act(r.action)}</td>${ms.map(m => `<td>${labelsCell(r[m])}</td>`).join("")}
      ${R.has_truth ? `<td>${r.truth ? (r.truth.labels.length ? r.truth.labels.map(lab).join(" ") : `<span class="hint">سليمة</span>`) : `<span class="hint">خلفية</span>`}</td>` : ""}</tr>`;
    }, 150)}
   <p class="hint">الصفوف المظللة بالأصفر: نتيجة الكشف الزوجي تختلف عن الكشف الدقيق. انقر على أي قاعدة لعرض الدليل.</p></div>`;
  let tm;
  $("#aq").addEventListener("input", e => { clearTimeout(tm); tm = setTimeout(() => { S.q.aq = e.target.value; S.tables.anom = { page: 0 }; render(true); }, 300); });
  $("#at").addEventListener("change", e => { S.q.at = e.target.value; S.tables.anom = { page: 0 }; render(true); });
  $("#adiff")?.addEventListener("change", e => { S.q.adiff = e.target.checked ? "1" : ""; S.tables.anom = { page: 0 }; render(true); });
};

PAGES.evidence = async () => {
  await loadDatasets();
  if (needDs()) return;
  const P = await api(`datasets/${S.ds}/policy`);
  const inModel = P.rows.filter(r => r.seq !== null).sort((a, b) => a.seq - b.seq);
  const rid = S.q.rule && inModel.find(r => r.policy_id === S.q.rule) ? S.q.rule : null;
  const opts = inModel.map(r => `<option value="${esc(r.policy_id)}" ${r.policy_id === rid ? "selected" : ""}>#${r.seq + 1} · ID ${esc(r.policy_id)} · ${esc(r.name || "")}</option>`).join("");
  const ifo = P.interfaces.map(i => `<option>${esc(i)}</option>`).join("");
  main().innerHTML = topbar("الأدلة وتتبّع التدفق", dsBar()) + `
  <div class="grid" style="grid-template-columns:minmax(0,1.6fr) minmax(0,1fr)">
    <div class="card"><h3>⚖️ دليل قاعدة</h3>
      <select id="ruleSel"><option value="">اختر قاعدة…</option>${opts}</select>
      <div id="ruleBox" style="margin-top:16px">${rid ? `<span class="spin"></span>` : `<p class="hint">اختر قاعدة لعرض مجموعة تطابقها، ومنطقتها الفعّالة، والقواعد المرتبطة بها، مع تدفقات شاهدة يمكن تجربتها على الجهاز.</p>`}</div>
    </div>
    <div class="card"><h3>🧭 تتبّع تدفق</h3>
      <p class="hint">أي قاعدة تقرّر هذا التدفق حسب النموذج؟ (مثل policy-lookup في الجهاز)</p>
      <div class="row"><div><label>واجهة الدخول</label><select id="tIn">${ifo}</select></div>
        <div><label>واجهة الخروج</label><select id="tOut">${P.summary.routes ? `<option value="">تلقائياً من التوجيه</option>` : ""}${P.interfaces.map((i, k) =>
          `<option ${!P.summary.routes && k === 1 ? "selected" : ""}>${esc(i)}</option>`).join("")}</select></div></div>
      <div class="row"><div><label>عنوان المصدر</label><input type="text" id="tSrc" value="10.10.0.5" class="ltr" style="direction:ltr"></div>
        <div><label>عنوان الوجهة</label><input type="text" id="tDst" value="198.51.100.10" style="direction:ltr"></div></div>
      <div class="row"><div><label>البروتوكول</label><select id="tProto"><option>tcp</option><option>udp</option><option>icmp</option><option>sctp</option></select></div>
        <div><label>المنفذ / نوع ICMP</label><input type="number" id="tPort" value="443"></div>
        <div><label>رمز ICMP</label><input type="number" id="tCode" value="0"></div></div>
      <div class="btns"><button class="btn pri" data-act="trace">تتبّع</button></div>
      <div id="traceBox" style="margin-top:14px"></div>
    </div>
  </div>`;
  $("#ruleSel").addEventListener("change", e => { S.q.rule = e.target.value; showRule(e.target.value); });
  if (rid) showRule(rid);
};

async function showRule(pid) {
  const box = $("#ruleBox");
  if (!pid) { box.innerHTML = ""; return; }
  box.innerHTML = `<span class="spin"></span>`;
  let D;
  try { D = await api(`datasets/${S.ds}/rule/${encodeURIComponent(pid)}`); }
  catch (e) { box.innerHTML = `<div class="note bad">${esc(e.message)}</div>`; return; }
  const L = D.labels || {};
  const e = L.effective || L.atomic || L.pairwise;
  const labels = e ? [...(e.labels || []), ...(e.collective ? ["collective"] : [])] : [];
  let h = `<div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
    <b style="font-size:18px">#${D.seq + 1} · ID ${esc(D.policy_id)} ${esc(D.name)}</b>${act(D.action)}
    ${D.exact ? badge("دقيقة", "b-ok") : badge("معتمة: " + D.opaque_reasons.join("، "), "b-warn")}</div>`;
  if (!Object.keys(L).length) h += `<div class="note warn">لم يُشغَّل الكشف على هذه المجموعة بعد؛ الأدلة أدناه محسوبة مباشرة من النموذج.</div>`;
  else {
    h += `<div class="tbl-wrap" style="margin-bottom:10px"><table class="t"><thead><tr><th>الكاشف</th><th>التصنيف</th></tr></thead><tbody>${
      Object.entries(L).map(([m, x]) => `<tr><td>${METHOD[m] || m}</td><td>${labelsCell(x)}</td></tr>`).join("")}</tbody></table></div>`;
    labels.forEach(l => { h += `<div class="explain"><b>${LBL[l]}:</b> ${EXPLAIN[l]}</div>`; });
    if (e && !labels.length && e.status !== "opaque") h += `<div class="note ok">لا يوجد شذوذ في هذه القاعدة.</div>`;
  }
  const E = D.effective || {};
  h += `<h3 style="margin-top:18px">المنطقة الفعّالة E<sub>k</sub></h3>`;
  if (E.status === "unresolved") h += `<div class="note warn">تجاوزت المنطقة الفعّالة حد الصناديق؛ لا يُعلن عنها شيء (غير محسومة).</div>`;
  else if (E.empty) h += `<div class="note bad">فارغة: كل تدفق تطابقه هذه القاعدة يُقرَّر قبل أن يصل إليها. القواعد الأسبق المتقاطعة معها مذكورة أدناه.</div>`;
  else if (E.witness) {
    const w = E.witness;
    h += `<p>تتكون من <b>${fmt(E.boxes)}</b> صندوقاً. هذا تدفق تقرّره هذه القاعدة فعلاً (جرّبه على الجهاز بـ policy-lookup):</p>${flowBox(w.flow)}
      <p style="margin-top:10px">مع القاعدة: ${act(w.with_rule.decision)} بالقاعدة <b>${esc(w.with_rule.policy)}</b> · لو حُذفت: ${act(w.without_rule.decision)}
      ${w.without_rule.policy === "0" ? "بالرفض الضمني" : "بالقاعدة <b>" + esc(w.without_rule.policy) + "</b>"}${w.without_rule.certain ? "" : " (غير مؤكد: قاعدة معتمة)"}</p>`;
  }
  if (D.earlier.length) {
    h += `<h3 style="margin-top:18px">قواعد أسبق تتقاطع معها <span class="sub">${D.earlier.length}</span></h3>
    <div class="tbl-wrap"><table class="t"><thead><tr><th>القاعدة</th><th>الإجراء</th><th>العلاقة</th><th>تدفق مشترك (شاهد)</th></tr></thead><tbody>${
      D.earlier.map(j => `<tr class="click" data-act="rule" data-id="${esc(j.policy_id)}"><td>#${j.seq + 1} · ${esc(j.policy_id)} ${esc(j.name)}</td><td>${act(j.action)}</td>
      <td>${badge(REL[j.relation] || j.relation, j.relation === "covers" || j.relation === "equal" ? "b-bad" : j.relation === "partial" ? "b-warn" : "")}</td>
      <td>${j.witness ? `<span class="ltr mono">${esc(j.witness.srcintf)}→${esc(j.witness.dstintf)} ${esc(j.witness.src)} → ${esc(j.witness.dst)} ${esc(j.witness.service)}</span>` : ""}</td></tr>`).join("")}</tbody></table></div>`;
  }
  h += `<h3 style="margin-top:18px">مجموعة التطابق B<sub>k</sub> <span class="sub">${fmt(D.match_boxes)} صندوق${D.match_boxes > 30 ? " (أول 30)" : ""}</span></h3>
  <div class="tbl-wrap"><table class="t"><thead><tr><th>الدخول</th><th>الخروج</th><th>المصدر</th><th>الوجهة</th><th>الخدمة</th></tr></thead><tbody>${
    D.match_set.map(b => `<tr><td class="n">${esc(b.srcintf)}</td><td class="n">${esc(b.dstintf)}</td><td class="n">${esc(b.src)}</td><td class="n">${esc(b.dst)}</td><td class="n">${esc(b.service)}</td></tr>`).join("")}</tbody></table></div>`;
  if (!D.exact) h += `<p class="hint">للقاعدة المعتمة: الجدول يعرض الحدّ الخارجي (ما قد تطابقه). يُستخدم الحدّ الداخلي (المؤكَّد) في إثبات التغطية، والخارجي في منع الادعاءات الخاطئة (القضية 1).</p>`;
  if (D.later.length) h += `<p class="hint" style="margin-top:12px">قواعد لاحقة تتقاطع معها: ${D.later.map(j => `<a href="#/evidence?rule=${encodeURIComponent(j.policy_id)}">${esc(j.policy_id)}</a>`).join("، ")}</p>`;
  box.innerHTML = h;
}

PAGES.e1 = async () => {
  await loadDatasets();
  const tab = S.q.tab || "1";
  const plats = await api("e1/platforms");
  const tabs = [["1", "1. سياسة الاختبار", "تُحمَّل على جهاز المختبر"], ["2", "2. تدفقات الاختبار", "10,000 تدفق من ملف الجهاز"],
    ["3", "3. سؤال الجهاز", "REST API أو CLI"], ["4", "4. المقارنة", "النسبة وفترة الثقة والجدول I"], ["5", "الحركة الحية", "سجل حركة حقيقي"]];
  const platOpts = sel => plats.map(p => `<option ${p.platform === sel ? "selected" : ""}>${esc(p.platform)}</option>`).join("");
  const dsOpts = S.datasets.map(d => `<option value="${esc(d.id)}">${esc(d.name)}</option>`).join("");
  const platCards = plats.length ? `<div class="grid g3" style="margin-bottom:18px">${plats.map(p => `<div class="card">
    <h3>🛡️ ${esc(p.platform)} <span class="sub">${esc(p.dataset_name || "")}</span></h3>
    <div class="nums"><div class="num"><b>${fmt(p.probes)}</b><span>تدفقات</span></div><div class="num ${p.answers && p.answers_filled < p.answers ? "red" : "green"}"><b>${fmt(p.answers)}</b><span>إجابات</span></div>
    <div class="num ${p.summary ? (p.summary.acceptance_met ? "green" : "red") : ""}"><b>${p.summary ? pct(p.summary.exact.rate) : "–"}</b><span>التطابق</span></div></div>
    ${p.answers && p.answers_filled < p.answers ? `<div class="note bad">${fmt(p.answers - p.answers_filled)} إجابة بلا رقم سياسة – راجع صيغة إجابة الجهاز قبل المتابعة.</div>` : ""}</div>`).join("")}</div>` : "";
  let body = "";
  if (tab === "1") body = `<div class="card"><h3>سياسة الاختبار</h3>
    <div class="note warn">للجهاز المختبري فقط. خذ نسخة احتياطية أولاً (execute backup config). السياسة تضيف كائنات ومنطقة ومساراً و~40 قاعدة ولا تحذف شيئاً.</div>
    <div class="row"><div><label>واجهة WAN</label><input type="text" id="e1Wan" value="wan"></div><div><label>واجهة LAN</label><input type="text" id="e1Lan" value="internal1"></div>
    <div><label>واجهة DMZ</label><input type="text" id="e1Dmz" value="internal2"></div><div><label>بوابة WAN (المسار الافتراضي)</label><input type="text" id="e1Gw" placeholder="192.168.1.1" style="direction:ltr"></div></div>
    <label class="check"><input type="checkbox" id="e1Ips"> ضبط عناوين LAN = 10.10.0.1/16 و DMZ = 172.20.0.1/16 (لا تفعّله إن كانت الإدارة عبر هذه المنافذ)</label>
    <div class="btns"><button class="btn pri" data-act="e1policy">إنشاء السياسة</button></div>
    <div id="e1Out" style="margin-top:14px"></div>
    <p class="hint">بعد تحميلها على الجهاز: صدّر <b class="ltr">show full-configuration</b> إلى ملف نصي، واستورده من صفحة البيانات، ثم انتقل إلى الخطوة 2.</p></div>`;
  if (tab === "2") body = `<div class="card"><h3>توليد تدفقات الاختبار</h3>
    ${S.datasets.length ? `<div class="row"><div><label>اسم المنصة</label><input type="text" id="e1Plat" placeholder="FG-30G أو VM" value="${esc(S.q.plat || "")}"></div>
    <div><label>ملف الجهاز المستورد (show full-configuration)</label><select id="e1Ds">${dsOpts}</select></div>
    <div><label>العدد</label><input type="number" id="e1N" value="10000" min="100"></div><div><label>البذرة</label><input type="number" id="e1Seed" value="7"></div></div>
    <div class="btns"><button class="btn pri" data-act="e1probes">توليد التدفقات</button></div>
    <p class="hint">التدفقات: أركان كل صندوق، ونقاط داخلية، وحواف داخل/خارج كل مجال، وتبديل الواجهات، وتدفقات عشوائية موجّهة. واجهة الخروج تُحدَّد من جدول التوجيه كما يفعل الجهاز.</p>` :
    `<div class="note warn">استورد أولاً ملف show full-configuration من صفحة <a href="#/data">البيانات</a>.</div>`}</div>`;
  if (tab === "3") body = plats.length ? `<div class="grid g2"><div class="card"><h3>عبر REST API</h3>
    <div class="row"><div><label>المنصة</label><select id="e1PlatL">${platOpts(S.q.plat)}</select></div><div><label>عنوان الجهاز</label><input type="text" id="e1Host" placeholder="192.168.1.99" style="direction:ltr"></div></div>
    <label>رمز API (مستخدم قراءة فقط، Trusted hosts = جهازك)</label><input type="password" id="e1Tok" autocomplete="off">
    <div class="row"><div><label>VDOM (اختياري)</label><input type="text" id="e1Vd"></div><div><label>تأخير بين الطلبات (ث)</label><input type="number" id="e1Delay" value="0.05" step="0.01"></div></div>
    <label class="check"><input type="checkbox" id="e1Ins"> شهادة الجهاز ذاتية التوقيع</label>
    <div class="btns"><button class="btn pri" data-act="e1lookup" data-pilot="1">تجربة أولية (100)</button><button class="btn" data-act="e1lookup">الاستعلام الكامل</button></div>
    <p class="hint">الرمز يُرسل إلى العملية في الذاكرة فقط ولا يُحفظ. الاستعلام يُستأنف تلقائياً إذا انقطع. بعد التجربة الأولية تأكّد أن بطاقة المنصة لا تُظهر إجابات بلا رقم سياسة.</p></div>
    <div class="card"><h3>بديل: CLI عبر SSH أو ملف إجابات</h3>
    <div class="row"><div><label>المنصة</label><select id="e1PlatC">${platOpts(S.q.plat)}</select></div><div class="auto"><a class="btn" id="e1CmdLink" href="#">⬇ أوامر diagnose</a></div></div>
    <p class="hint">نفّذ الأوامر في جلسة SSH مع تسجيل الجلسة، ثم ارفع ملف السجل هنا. أو ارفع ملف answers.jsonl.</p>
    <label>نوع الملف</label><select id="e1Kind"><option value="cli">سجل جلسة CLI</option><option value="jsonl">answers.jsonl</option></select>
    <label>الملف</label><input type="file" id="e1Ans">
    <div class="btns"><button class="btn pri" data-act="e1answers">رفع الإجابات</button></div></div></div>` :
    `<div class="card"><div class="note warn">ولّد التدفقات أولاً (الخطوة 2).</div></div>`;
  if (tab === "4") {
    const p = S.q.plat || plats.find(x => x.summary)?.platform || plats[0]?.platform;
    let sum = null;
    if (p && plats.find(x => x.platform === p)?.summary) { try { sum = await api(`e1/${encodeURIComponent(p)}/summary`); } catch { /* none */ } }
    const tbl = await api("e1/table");
    body = plats.length ? `<div class="card"><div class="row"><div><label>المنصة</label><select id="e1PlatX" data-change="plat">${platOpts(p)}</select></div>
      <div class="auto"><button class="btn pri" data-act="e1compare">مقارنة النموذج بالجهاز</button></div></div></div>` +
      (sum ? `<div class="grid g3" style="margin-top:18px">
        <div class="card">${ring(sum.exact.rate, `<b>القواعد الدقيقة</b><br>${fmt(sum.exact.agree)} / ${fmt(sum.exact.n)}<br><span class="hint">95% CI: ${pct(sum.exact.ci95[0])} – ${pct(sum.exact.ci95[1])}</span>`)}</div>
        <div class="card"><h3>معيار القبول</h3><p>اتفاق 100% في القرار ورقم السياسة على التدفقات الدقيقة: ${sum.acceptance_met ? badge("متحقق", "b-ok") : badge("غير متحقق", "b-bad")}</p>
          <p>اختلافات القرار: <b>${fmt(sum.decision_disagreements)}</b> · اختلافات رقم السياسة: <b>${fmt(sum.id_disagreements)}</b></p>
          <p class="hint">أي اختلاف يُحلَّل سببه؛ وإن بقي اختلاف بلا تفسير لا يُوصف النموذج بأنه مُتحقَّق منه.</p><p class="hint">إجابات مفقودة: ${fmt(sum.missing)} (لا تُحتسب تطابقاً)</p></div>
        <div class="card"><h3>المعتمة والكل</h3><p>معتمة (مستبعدة): ${pct(sum.opaque.rate)} من ${fmt(sum.opaque.n)}</p><p>كل التدفقات: ${pct(sum.all.rate)} من ${fmt(sum.all.n)}</p></div></div>
        <div class="card" style="margin-top:18px"><h3>الاختلافات <span class="sub">${sum.disagreements.length}</span>
          <a class="btn sm" href="/api/file?path=${encodeURIComponent("e1/" + p + "/e1_" + p + "_disagreements.csv")}">⬇ CSV للتحليل اليدوي</a></h3>
        ${sum.disagreements.length ? tableHTML("dis", ["#", "النوع", "الدخول→الخروج", "المصدر → الوجهة", "البروتوكول/المنفذ", "النموذج", "الجهاز"], sum.disagreements, d => `<tr>
          <td class="n">${esc(d.probe_id)}</td><td>${esc(d.kind)}</td><td class="n">${esc(d.srcintf)}→${esc(d.dstintf)}</td><td class="n">${esc(d.src)} → ${esc(d.dst)}</td>
          <td class="n">${esc(d.protocol)}/${esc(d.dport || d.icmptype)}</td><td class="n">${esc(d.model_policy)}</td><td class="n">${esc(d.device_policy)}</td></tr>`, 50) :
          `<div class="note ok">لا اختلافات في القواعد الدقيقة.</div>`}
        <p class="hint">أعد تنفيذ كل اختلاف يدوياً على الجهاز (diagnose firewall iprope lookup) واكتب السبب في عمود cause.</p></div>` : "") +
      `<div class="card" style="margin-top:18px"><h3>الجدول I (كل المنصات)</h3>${tbl.markdown ? mdTable(tbl.markdown) : `<p class="hint">لا توجد مقارنات بعد.</p>`}</div>` :
      `<div class="card"><div class="note warn">لا توجد منصات بعد.</div></div>`;
  }
  if (tab === "5") body = S.datasets.length ? `<div class="grid g2"><div class="card"><h3>1) أخذ عيّنة تدفقات حية</h3>
    <label>ملف الجهاز المستورد</label><select id="lvDs">${dsOpts}</select>
    <label>المضيفون: واجهة=عنوان (مسافة بين كل اثنين)</label><input type="text" id="lvHosts" value="internal1=10.10.0.5 internal2=172.20.1.9" style="direction:ltr">
    <label>العدد</label><input type="number" id="lvN" value="300">
    <div class="btns"><button class="btn pri" data-act="livesample">أخذ العيّنة</button></div><div id="lvOut"></div>
    <div class="note">فعّل السجل على كل القواعد (logtraffic all) وعلى الرفض الضمني. على كل مضيف اختبار: <code class="ltr">fgverify live-send --flows flows.csv --src-ip &lt;عنوانه&gt;</code>، ثم صدّر سجل forward traffic.</div></div>
    <div class="card"><h3>2) مقارنة سجل الحركة</h3><label>ملف سجل الحركة (نصي key=value)</label><input type="file" id="lvLog">
    <div class="btns"><button class="btn pri" data-act="livecompare">مقارنة</button></div><div id="lvRes"></div></div></div>` :
    `<div class="card"><div class="note warn">استورد ملف الجهاز أولاً.</div></div>`;
  main().innerHTML = topbar("التحقق من النموذج على الجهاز (E1)") + platCards +
    `<div class="stepper">${tabs.map(t => `<button class="${t[0] === tab ? "on" : ""}" data-act="tab" data-tab="${t[0]}"><b>${t[1]}</b><span>${t[2]}</span></button>`).join("")}</div>` + body;
  const cmd = $("#e1PlatC");
  if (cmd) { const upd = () => { $("#e1CmdLink").href = `/api/e1/${encodeURIComponent(cmd.value)}/cli-commands`; }; cmd.addEventListener("change", upd); upd(); }
};

PAGES.e2 = async () => {
  const [runs, ec] = await Promise.all([api("e2/runs"), api("e2/enumcheck")]);
  const sel = S.q.run || runs.find(r => r.complete)?.name || runs[0]?.name;
  let D = null;
  if (sel) { try { D = await api(`e2/${encodeURIComponent(sel)}/data`); } catch { /* none */ } }
  const busy = S.jobs.some(j => j.lane === "exp" && (j.status === "running" || j.status === "queued"));
  main().innerHTML = topbar("مقارنة طرق الكشف (E2)") + `
  <div class="grid g2">
    <div class="card"><h3>🧮 التحقق بالعدّ الشامل <span class="sub">يُشغَّل قبل أي قياس</span></h3>
      <p>يفحص الكاشفين الدقيقين على سياسات صغيرة بكل تدفق ممكن. يجب أن تكون النسبة 100%.</p>
      ${ec && ec.effective_rate != null ? `<div class="note ${ec.effective_rate === 1 && ec.atomic_rate === 1 ? "ok" : "bad"}">آخر فحص (${esc(ec.created)}، ${fmt(ec.policies)} سياسة): المناطق الفعّالة ${pct(ec.effective_rate)} · المسندات الذرية ${pct(ec.atomic_rate)}</div>` : ""}
      <div class="row"><div><label>عدد السياسات</label><input type="number" id="ecN" value="500"></div><div class="auto"><button class="btn pri" data-act="enumcheck">تشغيل</button></div></div></div>
    <div class="card"><h3>▶️ تشغيل جديد</h3>
      <div class="btns" style="margin-top:0"><button class="btn sm" data-act="preset" data-p="quick">سريع (دقائق)</button><button class="btn sm" data-act="preset" data-p="paper">شبكة الورقة الكاملة (ساعات)</button></div>
      <div class="row"><div><label>الاسم</label><input type="text" id="e2Name" value="run-${new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "")}"></div></div>
      <div class="row"><div><label>الأحجام</label><input type="text" id="e2Sizes" value="50 200 1000" style="direction:ltr"></div><div><label>البذور</label><input type="text" id="e2Seeds" value="42 43 44" style="direction:ltr"></div></div>
      <div class="row">${Object.entries(METHOD).map(([k, v]) => `<label class="check auto"><input type="checkbox" class="e2m" value="${k}" checked> ${v}</label>`).join("")}</div>
      <div class="btns"><button class="btn pri" data-act="e2run">بدء التشغيل</button></div>
      <p class="hint">كل كاشف يعمل في عملية مستقلة لقياس الزمن والذاكرة بدقة. التجارب تعمل واحدة تلو الأخرى؛ لا تُثقل الجهاز أثناءها.</p>
      ${busy ? `<div class="note warn">تجربة قيد التشغيل الآن.</div>` : ""}</div>
  </div>
  ${runs.length ? `<div class="card" style="margin-top:18px"><div class="toolbar"><b>التشغيل:</b><select id="e2Sel" data-change="run">${runs.map(r =>
    `<option value="${esc(r.name)}" ${r.name === sel ? "selected" : ""}>${esc(r.name)} · ${fmt(r.runs)} قياس ${r.complete ? "✓" : "…"}</option>`).join("")}</select></div>
  ${D ? `<div class="grid g2"><div>${logLine(D.time, "زمن التشغيل (ثانية، مقياس لوغاريتمي)")}</div><div>${logLine(D.memory, "ذروة ذاكرة العملية (MB)", 300, false)}</div></div>
    ${D.table2 ? `<h3 style="margin-top:18px">الجدول II</h3>${mdTable(D.table2)}` : `<p class="hint">يُنشأ الجدول II عند اكتمال التشغيل.</p>`}
    ${D.failures.length ? `<div class="note warn">قياسات فشلت أو تجاوزت الحد: ${D.failures.map(f => `${esc(METHOD[f.method] || f.method)} n=${esc(f.n_rules)} seed=${esc(f.seed)}`).join("، ")}</div>` : ""}
    ${Object.keys(D.figures).length ? `<h3 style="margin-top:18px">الشكل 2</h3><div class="grid g2 figs">${["fig2_ar.png", "fig2_en.png"].filter(f => D.figures[f]).map(f =>
      `<img src="/api/file?inline=1&path=${encodeURIComponent(D.figures[f])}" alt="${f}">`).join("")}</div>
      <div class="btns">${Object.entries(D.figures).map(([f, p]) => `<a class="btn sm" href="/api/file?path=${encodeURIComponent(p)}">⬇ ${f}</a>`).join("")}</div>` : ""}` : ""}
  </div>` : emptyState("🧪", "لا توجد تشغيلات بعد. ابدأ بتشغيل «سريع».")}`;
};

PAGES.report = async () => {
  const R = await api("report" + (S.q.run ? "?e2=" + encodeURIComponent(S.q.run) : ""));
  const e1p = R.e1 || [];
  const chk = (ok, text, link) => `<li>${ok ? "✅" : "⬜"} ${text} ${link ? `<a href="${link}">←</a>` : ""}</li>`;
  const fullE2 = R.e2 && R.e2.meta && (R.e2.meta.sizes || []).includes(5000);
  main().innerHTML = topbar("التقرير", `<a class="btn pri" href="/api/report.html${R.e2 ? "?e2=" + encodeURIComponent(R.e2.name) : ""}">⬇ تنزيل التقرير (HTML)</a>`) + `
  <div class="grid g2">
    <div class="card"><h3>✔️ ما تحتاجه الورقة</h3><ul class="check-list" style="list-style:none;padding:0">
      ${chk(R.enumcheck && R.enumcheck.effective_rate === 1, "التحقق بالعدّ الشامل (100%)", "#/e2")}
      ${chk(e1p.some(p => p.summary && /30/i.test(p.platform)), "E1 على FG-30G", "#/e1")}
      ${chk(e1p.filter(p => p.summary).length >= 2, "E1 على منصة ثانية (FortiGate-VM)", "#/e1")}
      ${chk(!!R.live, "فحص الحركة الحية", "#/e1?tab=5")}
      ${chk(!!R.e2, "تشغيل E2 مكتمل", "#/e2")}
      ${chk(fullE2, "شبكة E2 الكاملة (حتى 5,000 قاعدة)", "#/e2")}
      ${chk(R.production.some(p => p.source === "anonymised"), "سياسة إنتاج مُخفاة الهوية ومحلَّلة", "#/data")}
    </ul></div>
    <div class="card"><h3>🖥️ بيئة التشغيل</h3><p class="ltr">Python ${esc(R.info.python)} · NumPy ${esc(R.info.numpy)} · SciPy ${esc(R.info.scipy)} · Matplotlib ${esc(R.info.matplotlib)}</p>
      <p>${esc(R.info.os)} · fgverify ${esc(R.info.version)}</p><p class="hint">حد الصناديق ${fmt(R.info.settings.limit)} · مجلد العمل: <span class="ltr">${esc(R.info.workspace)}</span></p></div>
  </div>
  <div class="card" style="margin-top:18px"><h3>E1 – الجدول I</h3>${R.table1 ? mdTable(R.table1) : `<p class="hint">لا توجد مقارنات مع جهاز بعد.</p>`}
   ${R.live ? `<p>الحركة الحية: ${fmt(R.live.agree)} من ${fmt(R.live.certain)} متطابقة (${fmt(R.live.matched_in_log)} من ${fmt(R.live.flows)} وُجدت في السجل).</p>` : ""}</div>
  <div class="card" style="margin-top:18px"><h3>E2 – الجدول II ${R.e2_runs.length > 1 ? `<select id="repRun" data-change="run" style="width:auto;margin-inline-start:auto">${R.e2_runs.map(n => `<option ${R.e2 && n === R.e2.name ? "selected" : ""}>${esc(n)}</option>`).join("")}</select>` : ""}</h3>
   ${R.e2 ? mdTable(R.e2.table2) + (R.e2.figures["fig2_ar.png"] ? `<div class="figs" style="max-width:560px"><img src="/api/file?inline=1&path=${encodeURIComponent(R.e2.figures["fig2_ar.png"])}"></div>` : "") : `<p class="hint">لا يوجد تشغيل مكتمل.</p>`}</div>
  <div class="card" style="margin-top:18px"><h3>السياسات المستوردة</h3>${R.production.length ? tableHTML("prod", ["السياسة", "النوع", "القواعد", "معتمة", "قواعد بشذوذ", "تغطية جماعية", "فاتت الزوجي"], R.production, p => {
      const c = ((p.results || {}).effective || {}).counts || {};
      return `<tr><td>${esc(p.name)}</td><td>${badge(SOURCE[p.source] || p.source)}</td><td class="n">${fmt(p.summary.rules)}</td><td class="n">${fmt(p.summary.opaque)}</td>
      <td class="n">${fmt(c.rules_with_anomaly)}</td><td class="n">${fmt(c.collective)}</td><td class="n">${fmt(p.collective_missed)}</td></tr>`; }) : `<p class="hint">لا توجد سياسة مستوردة محلَّلة.</p>`}</div>`;
};

PAGES.jobs = async () => {
  const jobs = await api("jobs");
  const sel = S.q.job || jobs[0]?.id;
  let J = null;
  if (sel) { try { J = await api(`jobs/${sel}?tail=400`); } catch { /* gone */ } }
  const st = { queued: badge("في الانتظار", "b-grey"), running: badge("قيد التشغيل", ""), done: badge("اكتملت", "b-ok"), failed: badge("فشلت", "b-bad"), cancelled: badge("أُلغيت", "b-warn") };
  main().innerHTML = topbar("المهام") + `<div class="grid" style="grid-template-columns:minmax(0,1fr) minmax(0,1.3fr)">
   <div class="card"><h3>كل المهام</h3>${jobs.length ? tableHTML("jobs", ["المهمة", "الحالة", "البدء"], jobs, j => `<tr class="click" data-act="job" data-id="${j.id}" style="${j.id === sel ? "background:#f4f4ff" : ""}">
     <td>${esc(j.title)}</td><td>${st[j.status] || esc(j.status)}</td><td class="n">${esc(j.started || j.created)}</td></tr>`, 30) : `<p class="hint">لا مهام بعد.</p>`}</div>
   <div class="card"><h3>${J ? esc(J.title) : "السجل"} ${J && (J.status === "running" || J.status === "queued") ? `<button class="btn sm danger" data-act="canceljob" data-id="${J.id}" style="margin-inline-start:auto">إيقاف</button>` : ""}</h3>
     ${J ? `<p class="hint">${st[J.status] || ""} · الخطوة ${J.step}/${J.steps} · ${esc(J.started || "")} ${J.ended ? "← " + esc(J.ended) : ""}</p><pre class="log" id="jobLog">${esc((J.log || []).join("\n"))}</pre>` : ""}</div></div>`;
  const lg = $("#jobLog"); if (lg) lg.scrollTop = lg.scrollHeight;
  if (J && (J.status === "running" || J.status === "queued")) S.refresh = () => render(true);
};

PAGES.settings = async () => {
  const I = await api("info");
  const s = I.settings;
  main().innerHTML = topbar("الإعدادات") + `<div class="grid g2">
  <div class="card"><h3>حدود التحليل</h3>
    <label>حدّ الصناديق للكاشف الدقيق (فوقه تُعلَن القاعدة «غير محسومة»)</label><input type="number" id="stLimit" value="${s.limit}">
    <label>حدّ الذرّات للمحمولات الذرية (فوقه يفشل التشغيل كاملاً)</label><input type="number" id="stAp" value="${s.ap_limit}">
    <label>المهلة القصوى لكل قياس في E2 (ثانية)</label><input type="number" id="stTo" value="${s.timeout}">
    <div class="btns"><button class="btn pri" data-act="savesettings">حفظ</button></div>
    <p class="hint">الورقة تستخدم 100,000 صندوق. غيّرها فقط لتجارب إضافية واذكر ذلك في الورقة.</p></div>
  <div class="card"><h3>الاختبارات الذاتية</h3><p>33 اختباراً آلياً تتحقق من الجبر والنموذج والكواشف (مقابل العدّ الشامل) والقضيتين 1 و2 وإخفاء الهوية وأدوات E1.</p>
    <div class="btns"><button class="btn pri" data-act="tests" ${I.tests ? "" : "disabled"}>تشغيل الاختبارات</button></div>
    <h3 style="margin-top:22px">البيئة</h3><p class="ltr">fgverify ${esc(I.version)} · Python ${esc(I.python)} · NumPy ${esc(I.numpy)} · SciPy ${esc(I.scipy)} · Matplotlib ${esc(I.matplotlib)}</p>
    <p>${esc(I.os)}</p><p class="hint">مجلد العمل (كل البيانات والنتائج): <span class="ltr">${esc(I.workspace)}</span></p></div>
  <div class="card"><h3>التقنيات</h3><ul>
    <li><b>النموذج:</b> فضاء تدفقات خماسي الأبعاد، وصناديق صحيحة، ودلالة «أول تطابق» مع الرفض الضمني.</li>
    <li><b>الكشف الدقيق:</b> المناطق الفعّالة E<sub>k</sub> = B<sub>k</sub> \\ ∪ B<sub>j</sub> مع فهرسة NumPy.</li>
    <li><b>خطّا الأساس:</b> الكشف الزوجي (Al-Shaer)، والمسندات الذرية (Yang &amp; Lam).</li>
    <li><b>التحقق:</b> العدّ الشامل وضغط الإحداثيات كمرجع مستقل.</li>
    <li><b>الإحصاء:</b> Clopper–Pearson، Wilcoxon الدقيق، Bootstrap.</li>
    <li><b>الجهاز:</b> FortiOS REST policy-lookup و diagnose firewall iprope lookup.</li>
    <li><b>الخصوصية:</b> إخفاء هوية بحفظ البادئات (HMAC-SHA256).</li></ul></div>
  <div class="card"><h3>الأمان</h3><ul><li>الواجهة تعمل على هذا الجهاز فقط (127.0.0.1) ولا يمكن الوصول إليها من الشبكة.</li>
    <li>رمز API ومفتاح الإخفاء لا يُحفظان على القرص ولا في السجلات.</li><li>الصفحات الخارجية لا تستطيع إرسال أوامر إلى الواجهة.</li></ul></div></div>`;
};

/* ------------------------------------------------------------------ actions */
const ACT = {
  async demo(b) {
    await guard(async () => { const d = await post("datasets/sample"); S.ds = d.id; store.set("ds", d.id); await startDetect(d.id); nav("#/anomalies"); }, b);
  },
  async quickgen(b) {
    await guard(async () => {
      const d = await post("datasets/generate", { rules: 300, seed: Math.floor(Math.random() * 9000) + 100 });
      S.ds = d.id; store.set("ds", d.id); await startDetect(d.id); nav("#/anomalies");
    }, b);
  },
  async sample(b) { await ACT.demo(b); },
  async import(b) {
    const f = $("#impFile").files[0];
    if (!f) return toast("اختر ملفاً أولاً", "bad");
    await guard(async () => {
      const body = { name: val("impName") || f.name, file_name: f.name, text: await f.text(), vdom: $("#vdomBox").style.display === "none" ? null : val("impVdom"),
        anonymise: val("impAnon"), key: val("impKey") };
      let d;
      try { d = await post("datasets/import", body); }
      catch (e) {
        if (e.status === 409 && e.data.vdoms) {
          $("#impVdom").innerHTML = e.data.vdoms.map(v => `<option>${esc(v)}</option>`).join("");
          $("#vdomBox").style.display = ""; toast("الملف فيه عدة VDOMs: اختر واحداً ثم اضغط استيراد مجدداً", "bad"); return;
        }
        throw e;
      }
      S.ds = d.id; store.set("ds", d.id);
      toast(`تم الاستيراد: ${d.summary.rules} قاعدة (${d.summary.opaque} معتمة)`, "ok");
      if (val("impDetect")) { await startDetect(d.id); nav("#/anomalies"); } else render(true);
    }, b);
  },
  async generate(b) {
    await guard(async () => {
      const d = await post("datasets/generate", { rules: +val("gRules"), seed: +val("gSeed"), interfaces: +val("gIf"), nesting: +val("gNest"),
        group_fraction: +val("gGroup"), overlap: +val("gOver"), opaque: +val("gOpq") });
      S.ds = d.id; store.set("ds", d.id);
      toast(`تم توليد ${d.summary.rules} قاعدة`, "ok");
      if (val("gDetect")) { await startDetect(d.id); nav("#/anomalies"); } else render(true);
    }, b);
  },
  opends(b) { S.ds = b.dataset.id; store.set("ds", S.ds); nav("#/anomalies"); },
  policyds(b) { S.ds = b.dataset.id; store.set("ds", S.ds); nav("#/policy"); },
  async detectds(b) { await guard(async () => { await startDetect(b.dataset.id); render(true); }, b); },
  async delds(b) {
    const d = S.datasets.find(x => x.id === b.dataset.id);
    if (!await confirmBox(`حذف «${d ? d.name : b.dataset.id}» ونتائجها نهائياً؟`)) return;
    await guard(async () => { await api(`datasets/${b.dataset.id}`, { method: "DELETE" }); toast("حُذفت", "ok"); render(true); }, b);
  },
  async detect(b) {
    const ms = $$(".mchk").filter(x => x.checked).map(x => x.value);
    await guard(async () => { await startDetect(S.ds, ms); render(true); }, b);
  },
  rule(b) { nav(`#/evidence?rule=${encodeURIComponent(b.dataset.id)}`); },
  async trace(b) {
    await guard(async () => {
      const proto = val("tProto");
      const T = await post(`datasets/${S.ds}/trace`, { srcintf: val("tIn"), dstintf: val("tOut"), src: val("tSrc"), dst: val("tDst"), protocol: proto,
        port: +val("tPort"), icmptype: +val("tPort"), icmpcode: +val("tCode") });
      $("#traceBox").innerHTML = `${flowBox(T.flow)}${T.routed ? `<p class="hint">واجهة الخروج من جدول التوجيه: ${esc(T.flow.dstintf)}</p>` : ""}
        <p style="margin-top:12px"><span class="decision ${T.decision}">${T.decision === "accept" ? "سماح" : "رفض"}</span>
        &nbsp; ${T.policy === "0" ? "بالرفض الضمني (لا قاعدة تطابق)" : `بالقاعدة <a href="#/evidence?rule=${encodeURIComponent(T.policy)}"><b>${esc(T.policy)}</b></a>`}
        ${T.certain ? "" : badge("غير مؤكد: قاعدة معتمة قد تطابق قبلها", "b-warn")}</p>
        ${T.matches.length ? `<div class="tbl-wrap" style="margin-top:10px"><table class="t"><thead><tr><th>#</th><th>القاعدة</th><th>الإجراء</th><th>التطابق</th></tr></thead><tbody>${
        T.matches.map((m, i) => `<tr class="click" data-act="rule" data-id="${esc(m.policy_id)}"><td class="n">${m.seq + 1}</td><td>${esc(m.policy_id)} ${esc(m.name)}</td><td>${act(m.action)}</td>
        <td>${m.kind === "certain" ? (i === 0 || !T.matches.slice(0, i).some(x => x.kind === "certain") ? badge("المقرِّرة", "b-ok") : badge("تطابق لاحق (مظلَّلة لهذا التدفق)", "b-grey")) : badge("محتمل: " + (m.reasons || []).join("، "), "b-warn")}</td></tr>`).join("")}</tbody></table></div>` : ""}`;
    }, b);
  },
  page(b) { const st = S.tables[b.dataset.t]; st.page += +b.dataset.d; render(true); },
  tab(b) { S.q.tab = b.dataset.tab; nav(`#/e1?tab=${b.dataset.tab}`); },
  async e1policy(b) {
    await guard(async () => {
      const r = await post("e1/testpolicy", { wan: val("e1Wan"), lan: val("e1Lan"), dmz: val("e1Dmz"), gateway: val("e1Gw"), set_ips: val("e1Ips") });
      const url = URL.createObjectURL(new Blob([r.text], { type: "text/plain" }));
      $("#e1Out").innerHTML = `<div class="btns" style="margin:0 0 8px"><a class="btn" href="${url}" download="e1_test_policy.conf">⬇ تنزيل</a><button class="btn" data-act="copy" data-src="e1Txt">نسخ</button></div>
        <textarea id="e1Txt" style="min-height:320px" readonly>${esc(r.text)}</textarea>`;
    }, b);
  },
  async copy(b) { const t = $("#" + b.dataset.src); try { await navigator.clipboard.writeText(t.value); toast("نُسخ", "ok"); } catch { t.select(); document.execCommand("copy"); toast("نُسخ", "ok"); } },
  async e1probes(b) {
    const plat = val("e1Plat").trim();
    if (!plat) return toast("اكتب اسم المنصة (مثل FG-30G)", "bad");
    await guard(async () => { const j = await post("e1/probes", { platform: plat, dataset: val("e1Ds"), n: +val("e1N"), seed: +val("e1Seed") });
      S.jobs.unshift(j); drawTray(); S.q.plat = plat; toast("بدأ توليد التدفقات…"); }, b);
  },
  async e1lookup(b) {
    await guard(async () => {
      const j = await post("e1/lookup", { platform: val("e1PlatL"), host: val("e1Host"), token: val("e1Tok"), vdom: val("e1Vd"),
        insecure: val("e1Ins"), delay: +val("e1Delay"), pilot: !!b.dataset.pilot });
      $("#e1Tok").value = ""; S.jobs.unshift(j); drawTray(); toast("بدأ الاستعلام…");
    }, b);
  },
  async e1answers(b) {
    const f = $("#e1Ans").files[0];
    if (!f) return toast("اختر الملف", "bad");
    await guard(async () => { const r = await post("e1/answers", { platform: val("e1PlatC"), kind: val("e1Kind"), text: await f.text() });
      toast(`أُضيفت ${r.added} إجابة`, "ok"); render(true); }, b);
  },
  async e1compare(b) {
    await guard(async () => { const p = val("e1PlatX"); S.q.plat = p; const j = await post("e1/compare", { platform: p }); S.jobs.unshift(j); drawTray(); toast("بدأت المقارنة…"); }, b);
  },
  async livesample(b) {
    await guard(async () => {
      const r = await post("live/sample", { dataset: val("lvDs"), hosts: val("lvHosts"), n: +val("lvN") });
      $("#lvOut").innerHTML = `<div class="note ok">${r.flows} تدفقاً. <a class="btn sm" href="/api/file?path=live%2Fflows.csv">⬇ flows.csv</a></div>`;
    }, b);
  },
  async livecompare(b) {
    const f = $("#lvLog").files[0];
    if (!f) return toast("اختر ملف السجل", "bad");
    await guard(async () => {
      const r = await post("live/compare", { text: await f.text() });
      $("#lvRes").innerHTML = `<div style="margin-top:12px">${ring(r.certain ? r.agree / r.certain : null, `${fmt(r.agree)} / ${fmt(r.certain)} متطابقة<br><span class="hint">وُجد في السجل ${fmt(r.matched_in_log)} من ${fmt(r.flows)}<br>95% CI: ${pct(r.ci95[0])} – ${pct(r.ci95[1])}</span>`)}</div>
        ${r.rows.length ? `<div class="note bad">اختلافات: ${r.rows.map(x => `${esc(x.src)}→${esc(x.dst)} نموذج ${esc(x.model_policy)} / سجل ${esc(x.log_policy)}`).join("، ")}</div>` : ""}`;
    }, b);
  },
  async enumcheck(b) { await guard(async () => { const j = await post("e2/enumcheck", { policies: +val("ecN") }); S.jobs.unshift(j); drawTray(); toast("بدأ التحقق بالعدّ الشامل…"); }, b); },
  preset(b) {
    if (b.dataset.p === "paper") { $("#e2Sizes").value = "50 100 250 500 1000 2500 5000"; $("#e2Seeds").value = Array.from({ length: 30 }, (_, i) => 42 + i).join(" "); }
    else { $("#e2Sizes").value = "50 200 1000"; $("#e2Seeds").value = "42 43 44"; }
  },
  async e2run(b) {
    await guard(async () => {
      const j = await post("e2/run", { name: val("e2Name"), sizes: val("e2Sizes"), seeds: val("e2Seeds"), methods: $$(".e2m").filter(x => x.checked).map(x => x.value) });
      S.jobs.unshift(j); drawTray(); S.q.run = j.ref; toast("بدأت التجربة؛ تابع التقدم في لوحة المهام"); render(true);
    }, b);
  },
  job(b) { if (S.page === "jobs") { S.q.job = b.dataset.id; render(true); } else nav(`#/jobs?job=${b.dataset.id}`); },
  async canceljob(b) { await guard(async () => { await post(`jobs/${b.dataset.id}/cancel`); toast("أُرسل طلب الإيقاف"); }, b); },
  async savesettings(b) { await guard(async () => { await post("settings", { limit: +val("stLimit"), ap_limit: +val("stAp"), timeout: +val("stTo") }); toast("حُفظت الإعدادات", "ok"); }, b); },
  async tests(b) { await guard(async () => { const j = await post("tests"); S.jobs.unshift(j); drawTray(); nav(`#/jobs?job=${j.id}`); }, b); },
};
const CHANGE = {
  ds(e) { S.ds = e.value; store.set("ds", S.ds); S.tables = {}; delete S.q.rule; render(true); },
  plat(e) { S.q.plat = e.value; render(true); },
  run(e) { S.q.run = e.value; render(true); },
};
document.addEventListener("click", e => {
  const b = e.target.closest("[data-act]");
  if (!b) return;
  const f = ACT[b.dataset.act];
  if (f) { if (b.tagName === "A" && !b.getAttribute("href")) e.preventDefault(); f(b, e); }
});
document.addEventListener("change", e => { const c = e.target.dataset && e.target.dataset.change; if (c && CHANGE[c]) CHANGE[c](e.target); });

/* --------------------------------------------------------------- job tray */
function drawTray() {
  const active = S.jobs.filter(j => j.status === "running" || j.status === "queued").slice(0, 4);
  $("#tray").innerHTML = active.map(j => `<div class="job"><div class="h"><b>${esc(j.title)}</b>
    <span><button data-act="job" data-id="${j.id}">السجل</button> <button data-act="canceljob" data-id="${j.id}">إيقاف</button></span></div>
    <div class="last">${j.status === "queued" ? "في الانتظار…" : esc(j.last || "…")}</div><div class="bar"><i></i></div></div>`).join("");
}
async function pollJobs() {
  try {
    const jobs = await api("jobs");
    S.jobs = jobs;
    let changed = false;
    for (const j of jobs) {
      const prev = S.seen[j.id];
      if (prev && prev !== j.status && (j.status === "done" || j.status === "failed")) {
        changed = true;
        toast(`${j.status === "done" ? "✓ اكتملت" : "✗ فشلت"}: ${j.title}`, j.status === "done" ? "ok" : "bad");
      }
      S.seen[j.id] = j.status;
    }
    drawTray();
    if (S.page === "jobs" && S.refresh) S.refresh();
    else if (changed && ["anomalies", "data", "home", "e1", "e2", "report", "evidence"].includes(S.page)) {
      if (S.page !== "evidence") render(true);
    }
  } catch { /* server stopped */ }
}

/* ------------------------------------------------------------------ router */
async function render(keep) {
  const h = location.hash || "#/home";
  const [path, qs] = h.slice(2).split("?");
  const page = PAGES[path] ? path : "home";
  if (!keep) { S.q = Object.fromEntries(new URLSearchParams(qs || "")); S.tables = {}; }
  else { for (const [k, v] of new URLSearchParams(qs || "")) if (!(k in S.q)) S.q[k] = v; }
  S.page = page; S.refresh = null;
  $$("#nav a").forEach(a => a.classList.toggle("on", a.dataset.page === page));
  const y = keep ? window.scrollY : 0;
  try { await PAGES[page](); }
  catch (e) { main().innerHTML = topbar("خطأ") + `<div class="card"><div class="note bad">${esc(e.message)}</div></div>`; }
  window.scrollTo(0, y);
}
window.addEventListener("hashchange", () => render(false));
(async () => {
  try { const I = await api("info"); $("#foot").textContent = `fgverify ${I.version} · Python ${I.python}`; } catch { /* ignore */ }
  for (const j of await api("jobs").catch(() => [])) S.seen[j.id] = j.status;
  render(false);
  setInterval(pollJobs, 1500);
})();
