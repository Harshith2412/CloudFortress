// CloudFortress UI: dependency-free ES module. All data comes from the API; nothing is hard-coded or randomised.
const API = "/api/v1";
let token = null, me = null;
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function api(path, opts = {}) {
  const headers = {"Content-Type": "application/json", ...(opts.headers || {})};
  if (token) headers.Authorization = "Bearer " + token;
  const r = await fetch(API + path, {...opts, headers});
  const ct = r.headers.get("content-type") || "";
  const body = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(`${r.status}: ${body.error || body.detail && JSON.stringify(body.detail) || body}`);
  return body;
}
const can = perm => {
  const m = {plan: ["admin","operator"], approve: ["approver"], execute: ["admin","operator"], assess: ["admin","analyst","operator"],
             incident: ["admin","analyst"], lab: ["admin"], exception_request: ["admin","analyst"], exception_approve: ["approver"]};
  return me && me.roles.some(r => (m[perm] || []).includes(r));
};
const cls = s => `st-${esc(s)}`;

function table(rows, cols, opts = {}) {
  if (!rows.length) return `<p class="note">${esc(opts.empty || "No records.")}</p>`;
  const head = cols.map(c => `<th scope="col">${esc(c[1])}</th>`).join("");
  const body = rows.map(r => "<tr>" + cols.map(([k, , fmt]) => `<td>${fmt ? fmt(r[k], r) : esc(typeof r[k] === "object" ? JSON.stringify(r[k]) : r[k])}</td>`).join("") + "</tr>").join("");
  return `<div class="wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}
const status = v => `<span class="${cls(v)}">${esc(v)}</span>`;
const link = (route, label) => `<a href="#/${route}">${esc(label)}</a>`;

const PAGES = {
  overview: async () => {
    const s = await api("/status"); const c = s.coverage;
    return `<h1>Overview</h1><div class="grid">
      <div class="card"><div>Assets</div><div class="kpi">${s.assets.total}</div><div class="note">${s.assets.simulated} simulated · ${s.assets.live_local} live local</div></div>
      <div class="card"><div>Control pass ratio</div><div class="kpi">${c && c.pass_ratio !== null ? (c.pass_ratio*100).toFixed(1)+"%" : "N/A"}</div>
        <div class="note">${c ? `${c.counts.pass} pass / ${c.denominator} (fail ${c.counts.fail}, unknown ${c.counts.unknown}, exception ${c.counts.exception}; n/a ${c.counts.not_applicable} excluded)` : "No assessment run yet"}</div></div>
      <div class="card"><div>Open findings</div><div class="kpi">${s.findings.open + s.findings.reopened + s.findings.in_remediation}</div><div class="note">${s.findings.closed} closed · ${s.findings.excepted} excepted</div></div>
      <div class="card"><div>Open incidents</div><div class="kpi">${s.incidents_open}</div></div>
      <div class="card"><div>Jobs</div><div class="kpi">${Object.values(s.jobs).reduce((a,b)=>a+b,0)}</div><div class="note">${Object.entries(s.jobs).filter(([,v])=>v).map(([k,v])=>`${k}: ${v}`).join(", ") || "none"}</div></div>
      <div class="card"><div>Plans awaiting approval</div><div class="kpi">${s.plans_pending_approval}</div></div></div>
      <p class="note">Simulation clock ${esc(s.sim_clock)} · last assessment ${esc(s.last_assessment || "none")}</p>
      ${can("assess") ? `<button id="runassess">Run assessment</button>` : ""}`;
  },
  assets: async (q) => {
    const d = await api("/assets?limit=500" + (q ? "&q=" + encodeURIComponent(q) : ""));
    return `<h1>Assets</h1><label>Filter <input id="filter" value="${esc(q||"")}" aria-describedby="fh"></label><p id="fh" class="note">${d.total} assets; runtime class shows whether a record is simulated or a live local service.</p>` +
      table(d.items, [["id","ID",(v)=>link("asset/"+v, v)],["name","Name"],["asset_type","Type"],["department","Dept"],["owner","Owner",(v)=>v?esc(v):'<span class="st-fail">unowned</span>'],
                      ["criticality","Crit"],["zone","Zone"],["os","OS"],["runtime_class","Runtime"]]);
  },
  asset: async (id) => { const a = await api("/assets/" + encodeURIComponent(id)); return `<h1>${esc(a.name)}</h1><pre>${esc(JSON.stringify(a, null, 2))}</pre>`; },
  identities: async () => { const d = await api("/identities");
    return "<h1>Identities</h1>" + table(d.items, [["username","User"],["kind","Kind"],["department","Dept"],["status","Status",status],["groups","Groups"],["attributes","Attributes"]]); },
  controls: async (st) => {
    const d = await api("/evaluations?limit=1000" + (st ? "&status=" + encodeURIComponent(st) : ""));
    const opts = ["","pass","fail","unknown","not_applicable","exception"].map(s => `<option ${s===st?"selected":""}>${s}</option>`).join("");
    return `<h1>Control evaluations</h1><p class="note">Run ${esc(d.run_id || "none")}</p><label>Status <select id="stsel">${opts}</select></label>` +
      table(d.items, [["control_id","Control"],["subject","Subject"],["status","Status",status],["reason","Reason"],["source_class","Source"],["evidence_id","Evidence"]], {empty: "No evaluations — run an assessment."});
  },
  findings: async () => {
    const d = await api("/findings?limit=1000");
    return "<h1>Findings (risk ordered)</h1>" + table(d.items, [["id","ID",(v)=>link("finding/"+v, v)],["subject","Subject"],["title","Title"],["status","Status",status],
      ["risk","Priority",(r)=>r?esc(r.priority):"N/A"],["risk","Score",(r)=>r?esc(r.score):"N/A"],["risk","Exploit basis",(r)=>r?esc(r.components.exploit_basis):"N/A"],["source_class","Source class"]]);
  },
  finding: async (id) => { const f = await api("/findings/" + encodeURIComponent(id));
    return `<h1>${esc(f.id)}</h1>${can("assess") ? `<button data-verify="${esc(f.id)}">Independently re-verify</button>` : ""}<h2>Risk history</h2>` +
      table(f.risk_history, [["at","At"],["score","Score"],["priority","Priority"],["components","Components"]]) + `<h2>Record</h2><pre>${esc(JSON.stringify(f, null, 2))}</pre>`; },
  network: async () => { const t = await api("/lab/topology");
    return `<h1>Network zones</h1><p class="note">Default deny; first matching rule wins. Drift from baseline is flagged.</p>` +
      table(t.rules, [["id","Rule"],["src","Source zone"],["dst","Dest zone"],["port","Port"],["action","Action",(v)=>`<span class="${v==="allow"?"st-pass":"st-fail"}">${esc(v)}</span>`]]) +
      "<h2>Assets by zone</h2>" + table(t.assets, [["zone","Zone"],["name","Asset"],["ip","IP"],["runtime_class","Runtime"]]) +
      "<h2>VPN peers</h2>" + table(t.vpn_peers, [["id","Peer"],["identity","Identity"],["allowed_ips","Allowed IPs"],["expires_in_days","Expires (d)"],["revoked","Revoked"],["has_access","Access"]]); },
  events: async () => { const d = await api("/events?limit=500");
    return "<h1>Events & alerts</h1>" + table(d.items, [["source_ts","Source time"],["ingest_ts","Ingested"],["category","Category"],["severity","Severity"],["asset_id","Asset"],["alert_count","Count"],["payload","Payload"]]); },
  incidents: async () => { const d = await api("/incidents");
    return "<h1>Incidents</h1>" + table(d.items, [["id","ID"],["title","Title"],["severity","Severity"],["status","Status",status],["owner","Owner"],["runbook","Runbook"],
      ["id","Actions",(v,r)=>can("incident")?["assign","triage","contain","recover","close"].map(a=>`<button class="secondary" data-inc="${esc(v)}" data-act="${a}">${a}</button>`).join(" "):""],
      ["timeline","Timeline",(t)=>esc(t.map(x=>x.at.slice(0,19)+" "+x.entry).join(" | "))]]); },
  plans: async () => {
    const [p, w] = await Promise.all([api("/plans"), api("/workflows")]);
    const form = can("plan") ? `<form id="planform" class="card"><h2>New remediation plan (dry run)</h2><div class="row">
      <label>Workflow <select id="wf">${w.items.map(x=>`<option value="${esc(x.name)}">${esc(x.name)} (${esc(x.risk_tier)})</option>`).join("")}</select></label>
      <label>Target <input id="tg" required maxlength="128"></label><label>Params (JSON) <input id="pm" value="{}"></label><button>Preview</button></div><p id="perr" class="err" role="alert"></p></form>` : "";
    return "<h1>Plans & approvals</h1>" + form + table(p.items, [["id","Plan"],["workflow","Workflow"],["target","Target"],["plan_version","Ver"],["status","Status",status],["created_by","Author"],
      ["dry_run","Changes",(d)=>esc(JSON.stringify(d.changes))],
      ["id","Actions",(v,r)=>(can("approve")&&r.status==="pending_approval"?`<button data-approve="${esc(v)}" data-ver="${r.plan_version}" data-hash="${esc(r.plan_hash)}">Approve v${r.plan_version}</button> `:"")+
        (can("execute")&&["approved","pending_approval"].includes(r.status)?`<button class="secondary" data-exec="${esc(v)}">Execute</button>`:"")]]);
  },
  jobs: async (id) => {
    if (id) { const j = await api("/jobs/" + encodeURIComponent(id)); return `<h1>${esc(j.id)}</h1>` + table(j.steps, [["seq","#"],["name","Step"],["status","Status",status],["detail","Detail"]]) +
      "<h2>Rollback</h2>" + table(j.rollbacks, [["strategy","Strategy"],["outcome","Outcome",status],["detail","Detail"]], {empty:"No rollback performed."}) + `<pre>${esc(JSON.stringify(j.result, null, 2))}</pre>`; }
    const d = await api("/jobs");
    return "<h1>Remediation jobs</h1>" + table(d.items, [["id","Job",(v)=>link("jobs/"+v, v)],["workflow","Workflow"],["target","Target"],["status","Status",status],["attempts","Attempts"],["requested_by","Requested by"],["result","Approval",(r)=>esc(r.approval)]]);
  },
  exceptions: async () => { const d = await api("/exceptions");
    return "<h1>Exceptions</h1>" + table(d.items, [["id","ID"],["control_id","Control"],["subject","Subject"],["owner","Owner"],["status","Status",status],["expires_at","Expires"],["justification","Justification"],
      ["id","Decide",(v,r)=>can("exception_approve")&&r.status==="pending"?`<button data-exc="${esc(v)}" data-ok="1">Approve</button> <button class="secondary" data-exc="${esc(v)}" data-ok="0">Reject</button>`:""]]); },
  integrations: async () => { const d = await api("/integrations");
    return "<h1>Integration status</h1><p class=\"note\">Status is recorded per tool; only LIVE_LOCAL entries were executed in this environment.</p>" +
      table(d.tools, [["tool","Tool"],["capability","Capability"],["status","Status"],["version","Version",(v)=>v?esc(v):"not deployed"],["limitation","Limitation"]]); },
  evidence: async () => { const d = await api("/evidence?limit=200");
    return "<h1>Evidence</h1>" + table(d.items, [["id","ID"],["kind","Kind"],["source_class","Class"],["sha256","SHA-256",(v)=>`<code>${esc(v.slice(0,16))}…</code>`],["created_at","Created"],
      ["id","Verify",(v)=>`<button class="secondary" data-ev="${esc(v)}">verify</button>`]]); },
  audit: async () => { const [v, d] = await Promise.all([api("/audit/verify"), api("/audit?limit=300")]);
    return `<h1>Audit log</h1><p class="${v.ok?"st-pass":"st-fail"}">Hash chain ${v.ok?"verified":"BROKEN at "+v.broken_at_seq} (${v.checked} events)</p>` +
      table(d.items, [["seq","#"],["at","At"],["actor","Actor"],["action","Action"],["target","Target"],["correlation_id","Correlation"]]); },
  reports: async () => `<h1>Reports</h1><p>Generated from stored records at request time.</p><div class="row">${["md","csv","json"].map(f=>`<button data-report="${f}">Download ${f.toUpperCase()}</button>`).join("")}</div><pre id="rep"></pre>`,
};
const NAV = ["overview","assets","identities","controls","findings","network","events","incidents","plans","jobs","exceptions","integrations","evidence","audit","reports"];

async function render() {
  const [page, arg] = (location.hash.replace(/^#\//, "") || "overview").split("/");
  const fn = PAGES[page] || PAGES.overview;
  document.querySelectorAll("nav a").forEach(a => a.toggleAttribute("aria-current", a.dataset.p === page) || a.removeAttribute("aria-current"));
  document.querySelectorAll("nav a").forEach(a => { if (a.dataset.p === page) a.setAttribute("aria-current", "page"); });
  const v = $("#view"); v.innerHTML = `<p role="status">Loading…</p>`;
  try { v.innerHTML = await fn(arg ? decodeURIComponent(arg) : undefined); } catch (e) { v.innerHTML = `<p class="err" role="alert">Error: ${esc(e.message)}</p>`; }
  $("#main").focus();
}

document.addEventListener("click", async (e) => {
  const t = e.target.closest("button"); if (!t) return;
  try {
    if (t.id === "runassess") { await api("/assessments", {method: "POST"}); }
    else if (t.dataset.approve) { await api(`/plans/${t.dataset.approve}/approvals`, {method: "POST", body: JSON.stringify({plan_version: +t.dataset.ver, plan_hash: t.dataset.hash})}); }
    else if (t.dataset.exec) { const j = await api(`/plans/${t.dataset.exec}/execute`, {method: "POST", headers: {"Idempotency-Key": crypto.randomUUID()}}); location.hash = "#/jobs/" + j.id; return; }
    else if (t.dataset.inc) { await api(`/incidents/${t.dataset.inc}/${t.dataset.act}`, {method: "POST", body: JSON.stringify({})}); }
    else if (t.dataset.exc) { await api(`/exceptions/${t.dataset.exc}/decision`, {method: "POST", body: JSON.stringify({approve: t.dataset.ok === "1"})}); }
    else if (t.dataset.verify) { const r = await api(`/findings/${t.dataset.verify}/verify`, {method: "POST"}); alert(`fixed=${r.fixed} (${r.method})`); }
    else if (t.dataset.ev) { const r = await api(`/evidence/${t.dataset.ev}/verify`); t.textContent = r.match ? "hash OK" : "MISMATCH"; t.className = r.match ? "st-pass" : "st-fail"; return; }
    else if (t.dataset.report) { const f = t.dataset.report; const body = await api(`/reports/summary?fmt=${f}`);
      const text = typeof body === "string" ? body : JSON.stringify(body, null, 2); $("#rep").textContent = text;
      const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text])); a.download = `cloudfortress-report.${f}`; a.click(); return; }
    else if (t.id === "logout") { token = null; me = null; location.reload(); return; }
    else return;
    render();
  } catch (err) { alert(err.message); }
});
document.addEventListener("change", e => { if (e.target.id === "stsel") PAGES.controls(e.target.value).then(h => $("#view").innerHTML = h); });
document.addEventListener("input", e => { if (e.target.id === "filter") { clearTimeout(window._ft); window._ft = setTimeout(() => PAGES.assets(e.target.value).then(h => { $("#view").innerHTML = h; $("#filter").focus(); }), 300); } });
document.addEventListener("submit", async e => {
  e.preventDefault();
  if (e.target.id === "login") {
    try { const r = await api("/auth/login", {method: "POST", body: JSON.stringify({username: $("#u").value, password: $("#p").value})});
      token = r.access_token; me = await api("/me");
      $("#badge").textContent = `PROFILE: ${me.profile.toUpperCase()} — results are ${me.profile === "simulation" ? "SIMULATED" : "LIVE"}`;
      $("#who").textContent = `${me.sub} (${me.roles.join(", ")}; ${me.departments.join(", ")})`;
      $("#login").hidden = true; $("#view").hidden = false; $("#logout").hidden = false; $("#logout").id = "logout";
      const nav = $("#nav"); nav.hidden = false; nav.innerHTML = NAV.map(p => `<a href="#/${p}" data-p="${p}">${p}</a>`).join("");
      render();
    } catch (err) { $("#lerr").textContent = err.message; }
  } else if (e.target.id === "planform") {
    try { const p = await api("/plans", {method: "POST", body: JSON.stringify({workflow: $("#wf").value, target: $("#tg").value, params: JSON.parse($("#pm").value || "{}")})}); render(); }
    catch (err) { $("#perr").textContent = err.message; }
  }
});
window.addEventListener("hashchange", () => token && render());
