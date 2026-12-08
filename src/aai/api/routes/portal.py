"""Unified 13-Section Offline AI Command Centre Portal for Staarken AAI (zero external CDN assets)."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["portal"])

_PORTAL_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Staarken AAI — Offline AI Command Centre</title>
<style>
:root{--navy:#1f3a5f;--bg:#f3f6fb;--card:#fff;--border:#d4dce7;--text:#1a2433;--muted:#5a697d}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{background:var(--navy);color:#fff;padding:12px 20px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
header h1{margin:0;font-size:17px}.auth{display:flex;gap:8px;align-items:center}
.auth input{padding:6px 10px;border-radius:4px;border:0;min-width:220px}
.shell{display:flex;min-height:calc(100vh - 54px)}
aside{width:230px;background:#fff;border-right:1px solid var(--border);padding:10px 8px;flex-shrink:0}
aside button{width:100%;text-align:left;background:none;border:0;border-radius:6px;padding:9px 10px;cursor:pointer;font-weight:600;color:var(--muted);margin-bottom:2px;font-size:13px}
aside button.active{background:#e9eff7;color:var(--navy)}
main{flex:1;padding:18px 22px;max-width:1080px}
.sec{display:none}.sec.active{display:block}
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:14px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
input,textarea{padding:7px;border:1px solid var(--border);border-radius:4px;font:inherit;width:100%}
.btn{background:var(--navy);color:#fff;border:0;padding:8px 13px;border-radius:4px;cursor:pointer;font-weight:600;font-size:13px}
pre{background:#121a26;color:#dbe7f5;padding:12px;border-radius:6px;overflow:auto;font-size:12px;max-height:360px}
.badge{padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}
</style></head><body>
<header>
  <h1>Staarken InfoSec LLP — Offline AI Command Centre</h1>
  <div class="auth"><label>Token:</label><input id="tok" placeholder="Bearer token"></div>
</header>
<div class="shell">
<aside>
  <button class="active" onclick="showSec('assistant',this)">1. AI Assistant</button>
  <button onclick="showSec('vapt',this)">2. VAPT &amp; Assessments</button>
  <button onclick="showSec('grc',this)">3. GRC &amp; Compliance</button>
  <button onclick="showSec('intel',this)">4. Threat Intelligence</button>
  <button onclick="showSec('contracts',this)">5. Contract Intelligence</button>
  <button onclick="showSec('redteam',this)">6. Red Team Reporting</button>
  <button onclick="showSec('vciso',this)">7. vCISO Risk Mgmt</button>
  <button onclick="showSec('docs',this)">8. Document Intelligence</button>
  <button onclick="showSec('kb',this)">9. Knowledge Centre</button>
  <button onclick="showSec('agents',this)">10. Agent Management</button>
  <button onclick="showSec('models',this)">11. AI Model Management</button>
  <button onclick="showSec('gov',this)">12. Governance &amp; Audit</button>
  <button onclick="showSec('approval',this)">13. Human Approval Queue</button>
</aside>
<main>
  <section id="sec-assistant" class="sec active"><div class="card">
    <h3>1. AI Assistant (Central Agent Orchestrator)</h3>
    <textarea id="orch-inst" rows="3" placeholder="Describe objective (e.g. Check CVE-2024-9999 and assess compliance)..."></textarea>
    <div class="row" style="margin-top:8px">
      <button class="btn" onclick="planAndRun()">Create Plan &amp; Execute</button>
      <input id="plan-id" placeholder="Plan ID" style="max-width:220px">
      <button class="btn" onclick="loadPlan()">Inspect Plan</button>
    </div>
    <pre id="orch-out"></pre>
  </div></section>

  <section id="sec-vapt" class="sec"><div class="card">
    <h3>2. VAPT &amp; Security Assessments</h3>
    <div class="row">
      <input id="eid" placeholder="Engagement ID (e.g. ENG-2026-014)" style="flex:1">
      <button class="btn" onclick="loadRun()">Load Run</button>
      <button class="btn" onclick="approveRun()">Approve &amp; Finalize</button>
      <button class="btn" onclick="downloadDocx()">Download DOCX</button>
    </div>
    <p id="vapt-msg"></p><div id="vapt-list"></div>
  </div></section>

  <section id="sec-grc" class="sec"><div class="card">
    <h3>3. GRC &amp; Compliance (ISO 27001 SoA, RTP, CAPA &amp; Crosswalk)</h3>
    <textarea id="ev-json" rows="4">[{"control_id":"CTRL-LOG-01","description":"SIEM 180-day logs","verified":true}]</textarea>
    <div class="row" style="margin-top:8px">
      <button class="btn" onclick="callJson('/compliance/assess','ev-json','grc-out')">Run Crosswalk</button>
      <button class="btn" onclick="callJson('/grc/bundle','ev-json','grc-out')">Generate SoA / RTP / CAPA</button>
    </div>
    <pre id="grc-out"></pre>
  </div></section>

  <section id="sec-intel" class="sec"><div class="card">
    <h3>4. Threat Intelligence (Offline KEV &amp; EPSS)</h3>
    <div class="row">
      <input id="cve-id" value="CVE-2024-9999" style="flex:1">
      <button class="btn" onclick="lookupCVE()">Lookup CVE</button>
    </div>
    <pre id="intel-out"></pre>
  </div></section>

  <section id="sec-contracts" class="sec"><div class="card">
    <h3>5. Contract Intelligence (.docx / .pdf / .txt)</h3>
    <div class="row"><input type="file" id="cfile" style="flex:1"><button class="btn" onclick="reviewContract()">Review Contract</button></div>
    <pre id="c-out"></pre>
  </div></section>

  <section id="sec-redteam" class="sec"><div class="card">
    <h3>6. Red Team Reporting (Report-Only)</h3>
    <textarea id="rt-json" rows="5">{"engagement_id":"RT-1","client_name":"Acme","objective":"Test","steps":[{"step_id":"S1","timestamp":"2026-09-02T09:00:00Z","tactic":"Initial Access","technique_id":"T1566","technique_name":"Phishing","source_node":"Ext","target_node":"WS-1"}]}</textarea>
    <div class="row" style="margin-top:8px"><button class="btn" onclick="postRaw('/redteam/report','rt-json','rt-out')">Build Timeline &amp; Attack Graph</button></div>
    <pre id="rt-out"></pre>
  </div></section>

  <section id="sec-vciso" class="sec"><div class="card">
    <h3>7. vCISO Risk Management &amp; CERT-In 6h Triage</h3>
    <div class="row"><button class="btn" onclick="getJson('/vciso/digest','vciso-out')">Load vCISO Digest</button></div>
    <textarea id="inc-sum" rows="2">Unauthorized admin login detected with ransomware note.</textarea>
    <div class="row" style="margin-top:8px"><button class="btn" onclick="draftIncident()">Draft CERT-In 6h Notice</button></div>
    <pre id="vciso-out"></pre>
  </div></section>

  <section id="sec-docs" class="sec"><div class="card">
    <h3>8. Document Intelligence (Extract &amp; Version Diff)</h3>
    <div class="row"><input type="file" id="dfile" style="flex:1"><button class="btn" onclick="extractDoc()">Extract Text, Tables &amp; Citations</button></div>
    <pre id="doc-out"></pre>
  </div></section>

  <section id="sec-kb" class="sec"><div class="card">
    <h3>9. Knowledge Centre</h3>
    <p>Upload tenant-private or admin-governed <code>org_shared</code> playbooks &amp; policies, and search with grounded citations and conflict detection.</p>
    <div class="row">
      <input type="file" id="kb-file" style="flex:1">
      <select id="kb-dom" style="max-width:150px">
        <option value="vapt">vapt</option><option value="compliance">compliance</option>
        <option value="contracts">contracts</option><option value="incident">incident</option>
        <option value="threat_intel">threat_intel</option>
      </select>
      <label style="display:flex;align-items:center;gap:4px;font-size:12px"><input type="checkbox" id="kb-org"> org_shared</label>
      <button class="btn" onclick="indexKb()">Index to KB</button>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="kb-q" placeholder="Search KB (e.g. breach notification hours, SQLi...)" style="flex:1">
      <button class="btn" onclick="searchKb()">Search KB</button>
      <button class="btn" onclick="getJson('/kb/documents','kb-out')">List KB Docs</button>
      <button class="btn" onclick="getJson('/orchestrator/plans','kb-out')">KB Plans</button>
    </div>
    <pre id="kb-out"></pre>
  </div></section>

  <section id="sec-agents" class="sec"><div class="card">
    <h3>10. Agent Management &amp; Tool Allowlists</h3>
    <div class="row">
      <button class="btn" onclick="getJson('/orchestrator/agents','ag-out')">List Agents</button>
      <button class="btn" onclick="getJson('/orchestrator/tools','ag-out')">List Allowlisted Tools</button>
    </div>
    <pre id="ag-out"></pre>
  </div></section>

  <section id="sec-models" class="sec"><div class="card">
    <h3>11. AI Model Management &amp; Hardware Benchmark</h3>
    <div class="row">
      <button class="btn" onclick="getJson('/governance/status','mod-out')">Models, Routing &amp; Hardware</button>
      <button class="btn" onclick="postEmpty('/governance/benchmark','mod-out')">Run Tier Benchmark</button>
      <button class="btn" onclick="postEmpty('/governance/benchmark?all_agents=true','mod-out')">Run Multi-Agent Benchmark</button>
    </div>
    <pre id="mod-out"></pre>
  </div></section>

  <section id="sec-gov" class="sec"><div class="card">
    <h3>12. Governance &amp; Audit</h3>
    <div class="row">
      <button class="btn" onclick="getJson('/governance/status','gov-out')">Air-Gap Status</button>
      <button class="btn" onclick="getJson('/governance/network-isolation','gov-out')">Verify Network Isolation</button>
      <button class="btn" onclick="postEmpty('/governance/eval?all_agents=true','gov-out')">Run Multi-Agent Eval</button>
      <button class="btn" onclick="getJson('/governance/telemetry','gov-out')">Telemetry</button>
      <button class="btn" onclick="getJson('/governance/evidence-pack','gov-out')">Evidence Pack</button>
    </div>
    <pre id="gov-out"></pre>
  </div></section>

  <section id="sec-approval" class="sec"><div class="card">
    <h3>13. Human Approval Queue</h3>
    <div class="row">
      <button class="btn" onclick="getJson('/orchestrator/plans','app-out')">List Orchestrator Plans</button>
      <button class="btn" onclick="getJson('/vapt/runs','app-out')">List VAPT Runs</button>
      <input id="app-pid" placeholder="Plan ID to Approve/Reject" style="max-width:220px">
      <button class="btn" onclick="approvePlan(true)">Approve Plan</button>
      <button class="btn" onclick="approvePlan(false)">Reject Plan</button>
    </div>
    <pre id="app-out"></pre>
  </div></section>
</main></div>
<script>
const tok=()=>document.getElementById('tok').value;
const authHdr=()=>({'Authorization':'Bearer '+tok()});
function showSec(id,btn){
  document.querySelectorAll('.sec').forEach(s=>s.classList.remove('active'));
  document.querySelectorAll('aside button').forEach(b=>b.classList.remove('active'));
  document.getElementById('sec-'+id).classList.add('active'); btn.classList.add('active');
}
async function getJson(path,outId){const r=await fetch(path,{headers:authHdr()});document.getElementById(outId).textContent=JSON.stringify(await r.json(),null,2);}
async function postEmpty(path,outId){const r=await fetch(path,{method:'POST',headers:authHdr()});document.getElementById(outId).textContent=JSON.stringify(await r.json(),null,2);}
async function postRaw(path,inId,outId){const r=await fetch(path,{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:document.getElementById(inId).value});document.getElementById(outId).textContent=JSON.stringify(await r.json(),null,2);}
async function callJson(path,inId,outId){const r=await fetch(path,{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify({evidence:JSON.parse(document.getElementById(inId).value)})});document.getElementById(outId).textContent=JSON.stringify(await r.json(),null,2);}
async function planAndRun(){
  const p=await fetch('/orchestrator/plan',{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify({instruction:document.getElementById('orch-inst').value})});
  const pd=await p.json(); document.getElementById('plan-id').value=pd.plan_id||'';
  if(!p.ok){document.getElementById('orch-out').textContent=JSON.stringify(pd,null,2);return;}
  const ex=await fetch('/orchestrator/plans/'+encodeURIComponent(pd.plan_id)+'/execute?use_kb=true',{method:'POST',headers:authHdr()});
  document.getElementById('orch-out').textContent=JSON.stringify(await ex.json(),null,2);
}
async function indexKb(){
  const f=document.getElementById('kb-file').files[0]; if(!f)return;
  const dom=document.getElementById('kb-dom').value;
  const org=document.getElementById('kb-org').checked?'true':'false';
  const fd=new FormData(); fd.append('file',f);
  const r=await fetch('/kb/index?domain='+encodeURIComponent(dom)+'&shared_org='+org,{method:'POST',headers:authHdr(),body:fd});
  document.getElementById('kb-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function searchKb(){
  const dom=document.getElementById('kb-dom').value;
  const q=document.getElementById('kb-q').value;
  getJson('/kb/search?domain='+encodeURIComponent(dom)+'&q='+encodeURIComponent(q)+'&include_org_shared=true','kb-out');
}
async function loadPlan(){getJson('/orchestrator/plans/'+encodeURIComponent(document.getElementById('plan-id').value),'orch-out');}
async function approvePlan(ok){
  const pid=document.getElementById('app-pid').value;
  const r=await fetch('/orchestrator/plans/'+encodeURIComponent(pid)+'/approve',{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify({approved:ok,notes:ok?'Approved via portal':'Rejected'})});
  document.getElementById('app-out').textContent=JSON.stringify(await r.json(),null,2);
}
async function lookupCVE(){getJson('/vapt/intel/'+encodeURIComponent(document.getElementById('cve-id').value),'intel-out');}
async function reviewContract(){const fd=new FormData();fd.append('file',document.getElementById('cfile').files[0]);const r=await fetch('/contracts/review',{method:'POST',headers:authHdr(),body:fd});document.getElementById('c-out').textContent=JSON.stringify(await r.json(),null,2);}
async function extractDoc(){const fd=new FormData();fd.append('file',document.getElementById('dfile').files[0]);const r=await fetch('/documents/extract',{method:'POST',headers:authHdr(),body:fd});document.getElementById('doc-out').textContent=JSON.stringify(await r.json(),null,2);}
async function draftIncident(){
  const payload={incident_id:'INC-PORTAL-01',client_name:'Client',detected_at:new Date().toISOString(),summary:document.getElementById('inc-sum').value};
  const r=await fetch('/incident/draft',{method:'POST',headers:{...authHdr(),'Content-Type':'application/json'},body:JSON.stringify(payload)});
  document.getElementById('vciso-out').textContent=JSON.stringify(await r.json(),null,2);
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
</script></body></html>"""


@router.get("/portal", response_class=HTMLResponse)
def unified_portal():
    """Self-contained 13-section offline AI Command Centre portal."""
    return HTMLResponse(_PORTAL_HTML)
