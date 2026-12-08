"""Unified offline multi-phase LAN portal for Staarken AAI (zero external CDN assets)."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["portal"])

_PORTAL_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Staarken AAI Offline Operations Portal</title>
<style>
:root{--navy:#1f3a5f;--bg:#f4f7fb;--card:#fff;--border:#d4dce7;--text:#1a2433;--muted:#5a697d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{background:var(--navy);color:#fff;padding:14px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
header h1{margin:0;font-size:18px}.auth{display:flex;gap:8px;align-items:center}
.auth input{padding:6px 10px;border-radius:4px;border:0;min-width:220px}
nav{background:#fff;border-bottom:1px solid var(--border);padding:0 24px;display:flex;gap:4px;flex-wrap:wrap}
nav button{background:none;border:0;border-bottom:3px solid transparent;padding:12px 16px;cursor:pointer;font-weight:600;color:var(--muted)}
nav button.active{color:var(--navy);border-bottom-color:var(--navy)}
main{max-width:1080px;margin:20px auto;padding:0 16px}
.tab{display:none}.tab.active{display:block}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
input,textarea,select{padding:7px;border:1px solid var(--border);border-radius:4px;font:inherit;width:100%}
.btn{background:var(--navy);color:#fff;border:0;padding:8px 14px;border-radius:4px;cursor:pointer;font-weight:600}
pre{background:#121a26;color:#dbe7f5;padding:12px;border-radius:6px;overflow:auto;font-size:12px;max-height:360px}
.badge{padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}
</style></head><body>
<header>
  <h1>Staarken InfoSec LLP — Offline AAI Portal (Phases 1–4 &amp; Governance)</h1>
  <div class="auth"><label>Token:</label><input id="tok" placeholder="Bearer token"></div>
</header>
<nav>
  <button class="active" onclick="showTab('vapt',this)">Phase 1: VAPT</button>
  <button onclick="showTab('contracts',this)">Phase 2: Contracts</button>
  <button onclick="showTab('compliance',this)">Phase 3: Compliance &amp; Cloud</button>
  <button onclick="showTab('ops',this)">Phase 4 &amp; CERT-In 6h</button>
  <button onclick="showTab('gov',this)">LLM Ops &amp; Governance</button>
</nav>
<main>
  <section id="tab-vapt" class="tab active">
    <div class="card">
      <h3>VAPT Runs &amp; Reviewer Workbench</h3>
      <div class="row">
        <input id="eid" placeholder="Engagement ID (e.g. ENG-2026-014)" style="flex:1">
        <button class="btn" onclick="loadRun()">Load Run</button>
        <button class="btn" onclick="approveRun()">Approve &amp; Finalize</button>
        <button class="btn" onclick="downloadDocx()">Download DOCX</button>
      </div>
      <p id="vapt-msg"></p>
    </div>
    <div id="vapt-list"></div>
  </section>

  <section id="tab-contracts" class="tab">
    <div class="card">
      <h3>Contract Playbook Review (.docx / .pdf / .txt)</h3>
      <div class="row">
        <input type="file" id="cfile" style="flex:1">
        <button class="btn" onclick="reviewContract()">Review Contract</button>
      </div>
      <pre id="c-out">Upload a contract to evaluate against contract_playbook.yaml and breach_notification.yaml.</pre>
    </div>
  </section>

  <section id="tab-compliance" class="tab">
    <div class="card">
      <h3>Compliance Crosswalk &amp; Cloud Posture</h3>
      <textarea id="ev-json" rows="4">[{"control_id":"CTRL-LOG-01","description":"SIEM 180-day logs","verified":true}]</textarea>
      <div class="row" style="margin-top:8px">
        <button class="btn" onclick="runCompliance()">Assess Crosswalk</button>
      </div>
      <pre id="comp-out"></pre>
    </div>
  </section>

  <section id="tab-ops" class="tab">
    <div class="card">
      <h3>CERT-In 6-Hour Incident Drafter</h3>
      <div class="row">
        <input id="inc-id" value="INC-2026-001" style="flex:1">
        <input id="inc-client" value="Acme Payments" style="flex:1">
      </div>
      <textarea id="inc-sum" rows="3" placeholder="Incident summary / log excerpt...">Unauthorized admin SSH login observed from 203.0.113.50 with ransomware note.</textarea>
      <div class="row" style="margin-top:8px">
        <button class="btn" onclick="draftIncident()">Draft 6h Notice</button>
        <button class="btn" onclick="loadVciso()">Load vCISO Digest</button>
      </div>
      <pre id="ops-out"></pre>
    </div>
  </section>

  <section id="tab-gov" class="tab">
    <div class="card">
      <h3>Offline Air-Gap, Model Inventory &amp; Governance</h3>
      <div class="row">
        <button class="btn" onclick="loadGov('/governance/status')">Air-Gap &amp; Status</button>
        <button class="btn" onclick="loadGov('/governance/telemetry')">LLM Telemetry</button>
        <button class="btn" onclick="loadGov('/governance/corrections')">Corrections Summary</button>
        <button class="btn" onclick="loadGov('/governance/evidence-pack')">Evidence Pack</button>
      </div>
      <pre id="gov-out"></pre>
    </div>
  </section>
</main>
<script>
const tok=()=>document.getElementById('tok').value;
const authHdr=()=>({'Authorization':'Bearer '+tok()});
function showTab(id,btn){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.querySelectorAll('nav button').forEach(b=>b.classList.remove('active'));
  document.getElementById('tab-'+id).classList.add('active'); btn.classList.add('active');
}
async function loadRun(){
  const eid=document.getElementById('eid').value;
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid),{headers:authHdr()});
  const d=await r.json();
  if(!r.ok){document.getElementById('vapt-msg').textContent=d.detail||'Error';return;}
  const root=document.getElementById('vapt-list'); root.innerHTML='';
  d.findings.forEach(f=>{
    const el=document.createElement('div'); el.className='card';
    el.innerHTML=`<h4>${f.id}: ${f.title} <span class="badge" style="background:#${f.severity_color}">${f.severity} (${f.cvss.score})</span></h4>
    <label>CVSS Vector<input id="cv-${f.id}" value="${f.enriched.cvss_vector}"></label>
    <label>Description<textarea id="ds-${f.id}" rows="2">${f.enriched.description}</textarea></label>
    <label>Remediation<textarea id="rm-${f.id}" rows="2">${f.enriched.remediation}</textarea></label>
    <div class="row" style="margin-top:8px"><button class="btn" onclick="saveFinding('${f.id}',true)">Save &amp; Approve</button></div>`;
    root.appendChild(el);
  });
}
async function saveFinding(fid,approved){
  const eid=document.getElementById('eid').value;
  const body={cvss_vector:document.getElementById('cv-'+fid).value,description:document.getElementById('ds-'+fid).value,remediation:document.getElementById('rm-'+fid).value,reviewer_approved:approved};
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid)+'/findings/'+encodeURIComponent(fid),{method:'PATCH',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json();
  document.getElementById('vapt-msg').textContent=r.ok?`Saved ${fid} (approved=${d.reviewer_approved})`:(d.detail||'Error');
}
async function approveRun(){
  const eid=document.getElementById('eid').value;
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid)+'/approve',{method:'POST',headers:authHdr()});
  const d=await r.json();
  document.getElementById('vapt-msg').textContent=r.ok?`Approved ${eid}`:(d.detail||'Blocked');
}
async function downloadDocx(){
  const eid=document.getElementById('eid').value;
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid)+'/docx',{headers:authHdr()});
  if(!r.ok){document.getElementById('vapt-msg').textContent=(await r.json()).detail||'Blocked';return;}
  const blob=await r.blob(); const a=document.createElement('a');
  a.href=URL.createObjectURL(blob); a.download=eid+'.docx'; a.click();
}
async function reviewContract(){
  const fd=new FormData(); fd.append('file',document.getElementById('cfile').files[0]);
  const r=await fetch('/contracts/review',{method:'POST',headers:authHdr(),body:fd});
  document.getElementById('c-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function runCompliance(){
  const r=await fetch('/compliance/assess',{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify({evidence:JSON.parse(document.getElementById('ev-json').value)})});
  document.getElementById('comp-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function draftIncident(){
  const payload={incident_id:document.getElementById('inc-id').value,client_name:document.getElementById('inc-client').value,detected_at:new Date().toISOString(),summary:document.getElementById('inc-sum').value};
  const r=await fetch('/incident/draft',{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify(payload)});
  document.getElementById('ops-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function loadVciso(){
  const r=await fetch('/vciso/digest',{headers:authHdr()});
  document.getElementById('ops-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function loadGov(path){
  const r=await fetch(path,{headers:authHdr()});
  document.getElementById('gov-out').textContent=JSON.stringify(await r.json(),null,2);
}
</script></body></html>"""


@router.get("/portal", response_class=HTMLResponse)
def unified_portal():
    """Self-contained offline multi-phase operations portal."""
    return HTMLResponse(_PORTAL_HTML)
