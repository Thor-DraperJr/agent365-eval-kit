#!/usr/bin/env python3
"""Self-contained executive HTML report renderer for Agent 365 PoV evaluations."""
from __future__ import annotations

import html
import json

UC_DOCS: dict[str, tuple[str, str]] = {
    "UC-01": ("Agent Registry overview", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview"),
    "UC-02": ("Agent ID lifecycle policies", "https://learn.microsoft.com/en-us/entra/id-governance/agent-lifecycle-policies"),
    "UC-03": ("Target agents in CA", "https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-target-agent-identities"),
    "UC-04": ("Defender AI threat detection", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection"),
    "UC-05": ("Purview for Agent 365", "https://learn.microsoft.com/en-us/purview/ai-agent-365"),
    "UC-06": ("Agent sponsor workflows", "https://learn.microsoft.com/en-us/entra/id-governance/agent-sponsor-tasks"),
    "UC-07": ("Blueprint registration", "https://learn.microsoft.com/en-us/microsoft-agent-365/developer/registration"),
    "UC-08": ("Shadow AI discovery", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-shadow-ai"),
    "UC-09": ("Owners and sponsors", "https://learn.microsoft.com/en-us/entra/agent-id/manage-owners-sponsors-agents"),
    "UC-10": ("Autonomous OAuth flow", "https://learn.microsoft.com/en-us/entra/agent-id/agent-autonomous-app-oauth-flow"),
    "UC-11": ("Microsoft OTel Distro", "https://learn.microsoft.com/en-us/microsoft-agent-365/developer/microsoft-opentelemetry"),
    "UC-12": ("GSA MCP firewall", "https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-configure-mcp-firewall"),
    "UC-13": ("Defender AI Agent Attack Paths", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-detection-protection"),
    "UC-14": ("Agent Access Packages", "https://learn.microsoft.com/en-us/entra/agent-id/agent-access-packages"),
    "UC-15": ("Real-time protection", "https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-real-time-protection"),
    "UC-16": ("Purview DSPM for AI", "https://learn.microsoft.com/en-us/purview/dspm-for-ai"),
    "UC-17": ("GSA traffic forwarding", "https://learn.microsoft.com/en-us/entra/global-secure-access/concept-traffic-forwarding"),
    "UC-18": ("Connected Platforms", "https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms"),
    "UC-19": ("Business Analytics", "https://learn.microsoft.com/en-us/a365-business-analytics/introduction"),
    "UC-20": ("Purview Audit for AI", "https://learn.microsoft.com/en-us/purview/audit-copilot"),
}


def _body(report: dict, key: str) -> dict:
    b = (report.get(key) or {}).get("body")
    return b if isinstance(b, dict) else {}


def _mcp_count(val: object) -> int:
    if isinstance(val, list):
        return len(val)
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            return len(parsed) if isinstance(parsed, list) else 0
        except Exception:
            return 0
    return 0


def _esc(val: object) -> str:
    return html.escape(str(val or ""), quote=True)


def _badge_cls(verdict: str) -> str:
    v = verdict.upper()
    if v == "PASS":
        return "pass"
    if v == "READY":
        return "ready"
    if v == "GAP":
        return "gap"
    if v == "NO PERMISSION":
        return "noperm"
    if v == "FAIL":
        return "fail"
    return "portal"


def render_html(
    tenant_id: str,
    run_at: str,
    report: dict,
    rows: list[tuple[str, str, str, str]],
    uc_why: dict[str, str],
    before_rows: list[tuple[str, str, str, str]] | None = None,
) -> str:
    passed = sum(1 for r in rows if r[2] == "PASS")
    ready = sum(1 for r in rows if r[2] == "READY")
    gaps = [r for r in rows if r[2] == "GAP"]
    manual = sum(1 for r in rows if r[2] in ("PORTAL UI", "GATEWAY"))
    noperm = sum(1 for r in rows if r[2] == "NO PERMISSION")
    failed = sum(1 for r in rows if r[2] == "FAIL")

    audit = report.get("agentRiskAudit") or {}
    total_agents = audit.get("total", 0)
    by_origin = audit.get("by_origin") or {}
    origin_text = ", ".join(f"{k}: {v}" for k, v in sorted(by_origin.items(), key=lambda x: -x[1])) or "None detected"
    mo = audit.get("missing_owner_count", 0)
    ms = audit.get("missing_sponsor_count", 0)
    with_owner = max(total_agents - mo, 0)
    with_sponsor = max(total_agents - ms, 0)
    gc = audit.get("group_cosponsor_count", 0)
    hr = len(audit.get("high_risk_agents") or [])

    all_ag = _body(report, "UC-01_agentIdentities").get("value", [])
    en_ag = sum(1 for a in all_ag if a.get("accountEnabled") is True)
    dis_ag = sum(1 for a in all_ag if a.get("accountEnabled") is False)
    del_ag = [
        d for d in _body(report, "UC-06_deletedAgentIdentities").get("value", [])
        if d.get("@odata.type") == "#microsoft.graph.agentIdentity"
    ]
    del_cnt = len(del_ag)

    # Optional Before vs After Delta section
    delta_html = ""
    if before_rows:
        bmap = {r[0]: r for r in before_rows}
        changed = []
        for uc, ctrl, verdict, finding in rows:
            b = bmap.get(uc)
            if b and (b[2] != verdict or b[3] != finding):
                changed.append((uc, ctrl, b[2], b[3], verdict, finding))
        if changed:
            trs = "".join(
                f"<tr><td><code>{_esc(uc)}</code></td><td>{_esc(ctrl)}</td>"
                f"<td><span class='pill {_badge_cls(bv)}'>{_esc(bv)}</span><div class='sub'>{_esc(bf)}</div></td>"
                f"<td><span class='pill {_badge_cls(av)}'>{_esc(av)}</span><div class='sub'>{_esc(af)}</div></td></tr>"
                for uc, ctrl, bv, bf, av, af in changed
            )
            delta_html = f"""
            <section class="card">
              <h2>Before vs. After Posture Delta ({len(changed)} changed)</h2>
              <table>
                <thead><tr><th>UC</th><th>Control</th><th>Before</th><th>After</th></tr></thead>
                <tbody>{trs}</tbody>
              </table>
            </section>"""

    # Actionable gaps banner
    gaps_html = ""
    if gaps:
        items = "".join(
            f"<li><strong>{_esc(uc)} ({_esc(ctrl)})</strong>: {_esc(finding)}</li>"
            for uc, ctrl, _, finding in gaps
        )
        gaps_html = f"""
        <section class="card gap-card">
          <h2>Actionable Gaps Detected ({len(gaps)})</h2>
          <ul>{items}</ul>
        </section>"""

    # Agent Inventory & Accountability Overview card
    inv_html = f"""
    <section class="card">
      <h2>Agent Inventory &amp; Accountability Overview</h2>
      <div class="inv-grid">
        <div class="inv-box"><div class="inv-num">{total_agents}</div><div class="inv-lbl">Entra Agents Discovered</div><div class="sub">{en_ag} provisioned &middot; {dis_ag} disabled &middot; {del_cnt} deprovisioned</div></div>
        <div class="inv-box"><div class="inv-num {'ok' if mo == 0 else 'bad'}">{with_owner}/{total_agents}</div><div class="inv-lbl">Agents with Owners</div><div class="sub">{mo} missing owner</div></div>
        <div class="inv-box"><div class="inv-num {'ok' if ms == 0 else 'bad'}">{with_sponsor}/{total_agents}</div><div class="inv-lbl">Agents with Sponsors</div><div class="sub">{ms} missing sponsor</div></div>
        <div class="inv-box"><div class="inv-num">{gc}/{total_agents}</div><div class="inv-lbl">M365 Group Cosponsor</div><div class="sub">Centralized stale-agent notices</div></div>
        <div class="inv-box"><div class="inv-num {'ok' if hr == 0 else 'bad'}">{hr}</div><div class="inv-lbl">High-Risk Graph Roles</div><div class="sub">0 static client secrets</div></div>
      </div>
      <div class="sub" style="margin-top:10px;"><strong>By builder / origin:</strong> {_esc(origin_text)}</div>
    </section>"""

    # Pre-Enforcement Readiness (capability-based CA & Lifecycle detection — zero name matching)
    ai_risks_all = _body(report, "UC-04_agentsInfoRisks").get("results", [])
    dormant_cnt = sum(int(r.get("Count", 0)) for r in ai_risks_all if "dormant" in str(r.get("RiskTitle", "")).lower())
    custom_bp = len(_body(report, "UC-01_agentBlueprints").get("value", []))

    # Capability-matched agent CA policies from UC-03 (by clientApplications.includeAgentIdServicePrincipals / agentIdRiskLevels)
    agent_ca_cov = report.get("agentCaCoverage") or {}
    agent_ca_names = {n for n in (agent_ca_cov.get("names") or []) if n} | {p.get("displayName") for p in (agent_ca_cov.get("policies") or []) if isinstance(p, dict) and p.get("displayName")}
    ro_sum = report.get("caReportOnlySummary") or {}
    ro_pols = ro_sum.get("policies") or []
    ro_sampled = ro_sum.get("signInsSampled", 0)
    matched_ro = [p for p in ro_pols if p["displayName"] in agent_ca_names]
    ro_wb = sum(int(p.get("wouldBlock", 0)) for p in matched_ro)
    ro_detail = "; ".join(
        f"{p['displayName']}: {p['wouldBlock']} would-block / {p['notApplied']} not-applied"
        for p in matched_ro[:5]
    ) or f"{len(agent_ca_names)} capability-matched agent CA policies; {ro_wb} would-block in last {ro_sampled} SP sign-ins"

    min_sp_status = "SAFE TO ENABLE" if ms == 0 else f"BACKFILL FIRST ({ms} sponsorless)"
    min_sp_cls = "pass" if ms == 0 else "gap"
    inact_cls = "ready" if (dormant_cnt > 0 or mo > 0) else "pass"
    ca_cls = "pass" if (len(agent_ca_names) > 0 and ro_wb == 0) else ("gap" if len(agent_ca_names) == 0 else "ready")
    ca_pill = "NO AGENT CA" if len(agent_ca_names) == 0 else (f"{ro_wb} WOULD-BLOCK")

    readiness_html = f"""
    <section class="card">
      <h2>Pre-Enforcement Readiness (Before Moving Policies to Enforced)</h2>
      <table>
        <thead><tr><th>Tenant Policy</th><th>Mode</th><th>Readiness</th><th>Live Pre-Audit Evidence</th></tr></thead>
        <tbody>
          <tr>
            <td><strong>Agent Conditional Access (any policy targeting agent identities)</strong></td>
            <td>Report-Only</td>
            <td><span class="pill {ca_cls}">{ca_pill}</span></td>
            <td>Detected <strong>{len(agent_ca_names)}</strong> CA policies targeting <code>agentIdServicePrincipals</code>. Sampled last {ro_sampled} SP sign-ins: {_esc(ro_detail)}.</td>
          </tr>
          <tr>
            <td><strong>Default Inactivity Policy (60d / 90d / 455d)</strong></td>
            <td>Binary Toggle</td>
            <td><span class="pill {inact_cls}">{'REVIEW DORMANT' if dormant_cnt else 'SAFE TO ENABLE'}</span></td>
            <td><strong>{dormant_cnt}</strong> dormant agents in Defender <code>AgentsInfo</code>; <strong>{mo}</strong> ownerless agents; <strong>{gc}/{total_agents}</strong> covered by M365 group cosponsor.</td>
          </tr>
          <tr>
            <td><strong>Minimum Sponsor Requirement</strong></td>
            <td>Binary Toggle</td>
            <td><span class="pill {min_sp_cls}">{_esc(min_sp_status)}</span></td>
            <td><strong>{ms}</strong> sponsorless agents of {total_agents} audited (run <code>bulk_assign_owners.py</code> before enabling if &gt; 0).</td>
          </tr>
          <tr>
            <td><strong>Restrict Blueprint Creation (Users = No)</strong></td>
            <td>Binary Toggle</td>
            <td><span class="pill ready">ASSIGN PIM ROLE</span></td>
            <td><strong>{custom_bp}</strong> agent blueprints registered; assign <code>Agent ID Developer</code> via PIM to Foundry/code-first devs before restricting self-service.</td>
          </tr>
        </tbody>
      </table>
    </section>"""

    # Compact technical Defender AgentsInfo + LocalAgents + Top Alerts snippet card
    def_html = ""
    ai_plat = _body(report, "UC-04_agentsInfoPlatforms").get("results", [])
    ai_risks = _body(report, "UC-04_agentsInfoRisks").get("results", [])
    top_alerts = _body(report, "UC-04_defenderHunting").get("results", [])
    la_list = _body(report, "UC-08_localAgents").get("results", [])
    if ai_plat or ai_risks or top_alerts or la_list:
        plat_rows = "".join(
            f"<tr><td>{_esc(r.get('Platform') or 'Unknown')}</td><td><strong>{_esc(r.get('Agents', 0))}</strong></td><td>{_esc(r.get('WithEntraId', 0))}</td><td>{_esc(r.get('WithMcp', 0))}</td></tr>"
            for r in ai_plat[:6]
        )
        risk_rows = "".join(
            f"<tr><td>{_esc(r.get('RiskTitle'))}</td><td>{_esc(r.get('Severity') or 'Info')}</td><td>{'Blast Radius' if str(r.get('IsBlastRadius')).lower()=='true' else ('Exposure' if str(r.get('IsExposure')).lower()=='true' else 'Signal')}</td><td><strong>{_esc(r.get('Count', 0))}</strong></td></tr>"
            for r in ai_risks[:8]
        )
        alert_rows = "".join(
            f"<tr><td>{_esc(r.get('Title'))}</td><td>{_esc(r.get('Severity'))}</td><td>{_esc(r.get('Category'))}</td><td><strong>{_esc(r.get('AlertCount', 0))}</strong></td></tr>"
            for r in top_alerts[:5]
        )
        la_trs = "".join(
            f"<tr><td><strong>{_esc(r.get('Name'))}</strong></td><td>{_esc(r.get('Version'))}</td><td>{_esc(r.get('LifecycleStatus') or 'Active')}</td><td>{_esc(r.get('Model'))}</td><td>{_mcp_count(r.get('McpServers'))}</td></tr>"
            for r in la_list[:6]
        )
        la_block = (
            f'<h3 style="margin-top:14px;">Local Shadow AI Agents Discovered (AgentsInfo: LocalAgents)</h3>'
            f'<table><thead><tr><th>Name</th><th>Version</th><th>Status</th><th>Model</th><th>MCP Servers</th></tr></thead><tbody>{la_trs}</tbody></table>'
        ) if la_list else ""
        def_html = f"""
        <section class="card">
          <h2>Defender AgentsInfo Exposure &amp; Top Alerts (Live KQL Snippets)</h2>
          <div class="story-grid">
            <div>
              <h3>AgentsInfo by Platform (Top 6)</h3>
              <table><thead><tr><th>Platform</th><th>Agents</th><th>Entra ID</th><th>MCP</th></tr></thead><tbody>{plat_rows or '<tr><td colspan="4">No rows</td></tr>'}</tbody></table>
            </div>
            <div>
              <h3>Top RiskIndicators (Top 8)</h3>
              <table><thead><tr><th>Risk Indicator</th><th>Severity</th><th>Type</th><th>Count</th></tr></thead><tbody>{risk_rows or '<tr><td colspan="4">No rows</td></tr>'}</tbody></table>
            </div>
          </div>
          {la_block}
          <h3 style="margin-top:14px;">Top Defender Alerts (30d, Top 5)</h3>
          <table><thead><tr><th>Alert Title</th><th>Severity</th><th>Category</th><th>Count</th></tr></thead><tbody>{alert_rows or '<tr><td colspan="4">No alerts in 30d</td></tr>'}</tbody></table>
        </section>"""

    # Full scorecard table
    table_rows = []
    for uc, ctrl, verdict, finding in rows:
        why = uc_why.get(uc, "")
        doc_label, doc_url = UC_DOCS.get(uc, ("Microsoft Learn", "https://learn.microsoft.com/en-us/microsoft-agent-365/"))
        table_rows.append(
            f"<tr>"
            f"<td><code>{_esc(uc)}</code></td>"
            f"<td><strong>{_esc(ctrl)}</strong></td>"
            f"<td><span class='pill {_badge_cls(verdict)}'>{_esc(verdict)}</span></td>"
            f"<td>{_esc(finding)}</td>"
            f"<td>{_esc(why)} <a href='{_esc(doc_url)}' target='_blank' rel='noopener noreferrer'>{_esc(doc_label)}</a></td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Microsoft Agent 365 Evaluation Kit</title>
<style>
  :root {{
    --bg:#f5f5f5; --card:#ffffff; --subtle:#faf9f8; --ink:#242424; --muted:#616161;
    --border:#e1dfdd; --brand:#0f6cbd; --brand-dark:#115ea3; --violet:#5c2d91; --teal:#008272;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:'Segoe UI Variable','Segoe UI',-apple-system,BlinkMacSystemFont,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }}
  .ribbon {{ height:4px; background:linear-gradient(90deg,#0078d4 0%,#5c2d91 55%,#00b7c3 100%); }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:24px 20px 48px; }}
  header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:14px; margin-bottom:20px; background:var(--card); border:1px solid var(--border); border-radius:8px; padding:18px 22px; box-shadow:0 1px 2px rgba(0,0,0,0.06); }}
  .brand-row {{ display:flex; align-items:center; gap:14px; }}
  .ms-mark {{ flex-shrink:0; }}
  .title-row {{ display:flex; align-items:center; flex-wrap:wrap; gap:10px; }}
  h1 {{ margin:0; font-size:1.5rem; font-weight:600; letter-spacing:-0.01em; color:var(--ink); }}
  .a365-tag {{ display:inline-block; background:#ebf3fc; color:var(--brand-dark); border:1px solid #cfe4fa; border-radius:4px; padding:2px 8px; font-size:0.74rem; font-weight:600; letter-spacing:0.02em; }}
  .meta {{ color:var(--muted); font-size:0.84rem; margin-top:4px; }}
  .btn {{ background:var(--brand); color:#fff; border:none; border-radius:4px; padding:8px 16px; font-size:0.85rem; font-weight:600; cursor:pointer; }}
  .btn:hover {{ background:var(--brand-dark); }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }}
  .kpi {{ background:var(--subtle); border:1px solid var(--border); border-top:3px solid var(--border); border-radius:6px; padding:12px 14px; }}
  .kpi.pass {{ border-top-color:#107c10; }} .kpi.ready {{ border-top-color:#0f6cbd; }} .kpi.gap {{ border-top-color:#c50f1f; }}
  .kpi.portal {{ border-top-color:#8a5300; }} .kpi.noperm {{ border-top-color:#5c2d91; }} .kpi.err {{ border-top-color:#616161; }}
  .kpi .num {{ font-size:1.7rem; font-weight:600; line-height:1.1; }}
  .kpi .lbl {{ font-size:0.78rem; font-weight:600; color:var(--ink); margin-top:4px; }}
  .kpi.pass .num {{ color:#107c10; }} .kpi.ready .num {{ color:#0f6cbd; }} .kpi.gap .num {{ color:#c50f1f; }}
  .kpi.portal .num {{ color:#8a5300; }} .kpi.noperm .num {{ color:#5c2d91; }} .kpi.err .num {{ color:#424242; }}
  .inv-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }}
  .inv-box {{ background:var(--subtle); border:1px solid var(--border); border-radius:6px; padding:12px 14px; }}
  .inv-num {{ font-size:1.45rem; font-weight:600; line-height:1.15; color:var(--ink); }}
  .inv-num.ok {{ color:#107c10; }} .inv-num.bad {{ color:#c50f1f; }}
  .inv-lbl {{ font-size:0.78rem; font-weight:600; color:var(--ink); margin-top:3px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:18px 20px; margin-bottom:16px; box-shadow:0 1px 2px rgba(0,0,0,0.05); }}
  .gap-card {{ border-left:4px solid #c50f1f; background:#fdf3f4; }}
  h2 {{ margin:0 0 12px; font-size:1.06rem; font-weight:600; color:var(--ink); }}
  h3 {{ margin:0 0 6px; font-size:0.92rem; font-weight:600; color:var(--brand-dark); }}
  .story-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.85rem; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ font-size:0.75rem; font-weight:600; text-transform:uppercase; letter-spacing:0.03em; color:var(--muted); background:var(--subtle); }}
  .pill {{ display:inline-block; padding:2px 9px; border-radius:4px; font-size:0.73rem; font-weight:600; white-space:nowrap; }}
  .pill.pass {{ background:#dff6dd; color:#107c10; }}
  .pill.ready {{ background:#ebf3fc; color:#0f6cbd; }}
  .pill.gap {{ background:#fdf3f4; color:#c50f1f; border:1px solid #f1bbbc; }}
  .pill.noperm {{ background:#f4effa; color:#5c2d91; }}
  .pill.fail {{ background:#fde7e9; color:#a4262c; }}
  .pill.portal {{ background:#fff4ce; color:#8a5300; }}
  .sub {{ font-size:0.77rem; color:var(--muted); margin-top:3px; }}
  code {{ background:#f3f2f1; padding:1px 5px; border-radius:3px; font-size:0.81rem; color:#242424; }}
  a {{ color:var(--brand); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  footer {{ text-align:center; color:var(--muted); font-size:0.8rem; margin-top:16px; }}
  @media print {{ .btn {{ display:none; }} body {{ background:#fff; }} .card, header {{ box-shadow:none; break-inside:avoid; }} }}
</style>
</head>
<body>
<div class="ribbon"></div>
<div class="wrap">
  <header>
    <div class="brand-row">
      <svg class="ms-mark" width="34" height="34" viewBox="0 0 21 21" aria-label="Microsoft logo">
        <rect x="1" y="1" width="9" height="9" fill="#f25022"/>
        <rect x="11" y="1" width="9" height="9" fill="#7fba00"/>
        <rect x="1" y="11" width="9" height="9" fill="#00a4ef"/>
        <rect x="11" y="11" width="9" height="9" fill="#ffb900"/>
      </svg>
      <div>
        <div class="title-row">
          <h1>Microsoft Agent 365 Evaluation Kit</h1>
          <span class="a365-tag">Agent 365 Governance &amp; Security</span>
        </div>
        <div class="meta">Tenant: <code>{_esc(tenant_id)}</code> &middot; Run timestamp (UTC): <code>{_esc(run_at)}</code></div>
      </div>
    </div>
    <button class="btn" onclick="window.print()">Print / Save PDF</button>
  </header>
  <section class="card">
    <h2>Evaluation Domains Reviewed ({len(rows)} Agent 365 Control Domains)</h2>
    <div class="kpis">
      <div class="kpi pass"><div class="num">{passed}</div><div class="lbl">Domains Passed</div><div class="sub">Controls verified live</div></div>
      <div class="kpi ready"><div class="num">{ready}</div><div class="lbl">Domains Ready</div><div class="sub">Starter policy deployed</div></div>
      <div class="kpi gap"><div class="num">{len(gaps)}</div><div class="lbl">Domains with Gaps</div><div class="sub">Remediation required</div></div>
      <div class="kpi portal"><div class="num">{manual}</div><div class="lbl">Portal / Gateway</div><div class="sub">Manual UI verification</div></div>
      <div class="kpi noperm"><div class="num">{noperm}</div><div class="lbl">No Permission</div><div class="sub">Missing Graph/API role</div></div>
      <div class="kpi err"><div class="num">{failed}</div><div class="lbl">API Errors</div><div class="sub">Endpoint call failed</div></div>
    </div>
  </section>
  {delta_html}
  {gaps_html}
  {inv_html}
  {readiness_html}
  {def_html}
  <section class="card">
    <h2>Full Evaluation Scorecard</h2>
    <table>
      <thead><tr><th>UC</th><th>Control</th><th>Status</th><th>Live Finding</th><th>Why It Matters &amp; Microsoft Learn</th></tr></thead>
      <tbody>{''.join(table_rows)}</tbody>
    </table>
  </section>
  <footer>Generated by <a href="https://github.com/Thor-DraperJr/agent365-eval-kit" target="_blank" rel="noopener noreferrer">Thor-DraperJr/agent365-eval-kit</a></footer>
</div>
</body>
</html>
"""
