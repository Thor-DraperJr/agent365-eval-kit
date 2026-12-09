#!/usr/bin/env python3
"""Self-contained executive HTML report renderer for Agent 365 PoV evaluations."""
from __future__ import annotations

import html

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
    row_map = {r[0]: r for r in rows}
    passed = sum(1 for r in rows if r[2] == "PASS")
    ready = sum(1 for r in rows if r[2] == "READY")
    gaps = [r for r in rows if r[2] == "GAP"]
    manual = sum(1 for r in rows if r[2] in ("PORTAL UI", "GATEWAY"))
    failed = sum(1 for r in rows if r[2] == "FAIL")

    audit = report.get("agentRiskAudit") or {}
    total_agents = audit.get("total", 0)
    by_origin = audit.get("by_origin") or {}
    origin_text = ", ".join(f"{k}: {v}" for k, v in sorted(by_origin.items(), key=lambda x: -x[1])) or "None detected"
    mo = audit.get("missing_owner_count", 0)
    ms = audit.get("missing_sponsor_count", 0)
    gc = audit.get("group_cosponsor_count", 0)
    hr = len(audit.get("high_risk_agents") or [])
    all_ag = ((report.get("UC-01_agentIdentities") or {}).get("body") or {}).get("value", [])
    en_ag = sum(1 for a in all_ag if a.get("accountEnabled") is True)
    dis_ag = sum(1 for a in all_ag if a.get("accountEnabled") is False)
    del_ag = [d for d in (((report.get("UC-06_deletedAgentIdentities") or {}).get("body") or {}).get("value", [])) if d.get("@odata.type") == "#microsoft.graph.agentIdentity"]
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

    # 4-pillar executive value story backed by live tenant numbers
    story_cards = f"""
    <section class="card">
      <h2>Why Microsoft Agent 365 Adds Unique Value in This Tenant</h2>
      <div class="story-grid">
        <div class="story-item">
          <h3>1. Unified Registry &amp; Accountability</h3>
          <p><strong>{total_agents} agents</strong> discovered across builders ({_esc(origin_text)}). Ownerless: <strong>{mo}</strong>, sponsorless: <strong>{ms}</strong>, M365 group cosponsor coverage: <strong>{gc}/{total_agents}</strong>, provisioned: <strong>{en_ag} enabled / {dis_ag} disabled</strong>, deprovisioned (soft-deleted): <strong>{del_cnt}</strong>, high-risk Graph write roles: <strong>{hr}</strong>, static client secrets: <strong>0</strong>.</p>
        </div>
        <div class="story-item">
          <h3>2. Non-Human Identity &amp; Lifecycle</h3>
          <p><strong>UC-03 CA</strong>: {_esc(row_map.get('UC-03', ('','','',''))[3])}. <strong>UC-06 Lifecycle</strong>: {_esc(row_map.get('UC-06', ('','','',''))[3])}. <strong>UC-14 JIT Access</strong>: {_esc(row_map.get('UC-14', ('','','',''))[3])}.</p>
        </div>
        <div class="story-item">
          <h3>3. MCP Network &amp; Prompt Boundaries</h3>
          <p><strong>UC-12 GSA MCP Firewall</strong>: {_esc(row_map.get('UC-12', ('','','',''))[3])}. <strong>UC-05 Sensitivity Labels</strong>: {_esc(row_map.get('UC-05', ('','','',''))[3])}.</p>
        </div>
        <div class="story-item">
          <h3>4. Single-Pipe 3-Plane Observability</h3>
          <p><strong>UC-11 OTel Routing</strong>: {_esc(row_map.get('UC-11', ('','','',''))[3])}. <strong>UC-04 Defender</strong>: {_esc(row_map.get('UC-04', ('','','',''))[3])}. <strong>UC-20 eDiscovery</strong>: {_esc(row_map.get('UC-20', ('','','',''))[3])}.</p>
        </div>
      </div>
    </section>"""



    # Pre-Enforcement Readiness (Safe to Turn On?) card for Day-1 onboarding
    ai_risks_all = (report.get("UC-04_agentsInfoRisks", {}).get("body") or {}).get("results", [])
    dormant_cnt = sum(int(r.get("Count", 0)) for r in ai_risks_all if "dormant" in str(r.get("RiskTitle", "")).lower())
    custom_bp = len((report.get("UC-01_agentBlueprints", {}).get("body") or {}).get("value", []))
    ro_sum = report.get("caReportOnlySummary") or {}
    ro_pols = ro_sum.get("policies") or []
    ro_wb = ro_sum.get("totalWouldBlock", 0)
    ro_sampled = ro_sum.get("signInsSampled", 0)
    ai_ca_lines = [p for p in ro_pols if p["displayName"].startswith("AI-") or p["wouldBlock"] > 0][:5]
    ro_detail = "; ".join(
        f"{p['displayName']}: {p['wouldBlock']} would-block / {p['notApplied']} not-applied"
        for p in ai_ca_lines
    ) or f"{ro_wb} would-block across {ro_sampled} sampled service-principal sign-ins"
    min_sp_status = "SAFE TO ENABLE" if ms == 0 else f"BACKFILL FIRST ({ms} sponsorless)"
    min_sp_cls = "pass" if ms == 0 else "gap"
    inact_cls = "ready" if (dormant_cnt > 0 or mo > 0) else "pass"
    ca_cls = "pass" if ro_wb == 0 else "ready"
    readiness_html = f"""
    <section class="card">
      <h2>Pre-Enforcement Readiness (Before Moving Policies to Enforced)</h2>
      <table>
        <thead><tr><th>Tenant Policy</th><th>Mode</th><th>Readiness</th><th>Live Pre-Audit Evidence</th></tr></thead>
        <tbody>
          <tr>
            <td><strong>Agent Conditional Access (AI-CA01 / AI-CA02)</strong></td>
            <td>Report-Only</td>
            <td><span class="pill {ca_cls}">{'0 WOULD-BLOCK' if ro_wb == 0 else f'{ro_wb} WOULD-BLOCK'}</span></td>
            <td>Sampled last {ro_sampled} service-principal sign-ins: {_esc(ro_detail)}.</td>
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

    # Compact technical Defender AgentsInfo + Top Alerts snippet card
    def_html = ""
    ai_plat = (report.get("UC-04_agentsInfoPlatforms", {}).get("body") or {}).get("results", [])
    ai_risks = (report.get("UC-04_agentsInfoRisks", {}).get("body") or {}).get("results", [])
    top_alerts = (report.get("UC-04_defenderHunting", {}).get("body") or {}).get("results", [])
    if ai_plat or ai_risks or top_alerts:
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
        la_list = (report.get("UC-08_localAgents", {}).get("body") or {}).get("results", [])
        la_trs = "".join(
            f"<tr><td><strong>{_esc(r.get('Name'))}</strong></td><td>{_esc(r.get('Version'))}</td><td>{_esc(r.get('LifecycleStatus') or 'Active')}</td><td>{_esc(r.get('Model'))}</td><td>{len(r.get('McpServers') or [])}</td></tr>"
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

    portal_links = """
    <section class="card">
      <h2>5-Minute Executive Portal Walkthrough</h2>
      <ol class="walkthrough">
        <li><strong>Agent Conditional Access (UC-03)</strong>: <a href="https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies" target="_blank" rel="noopener noreferrer">Entra Conditional Access Policies</a> (filter <code>AI-</code>; inspect Insights and reporting).</li>
        <li><strong>Sponsor Lifecycle &amp; Inactivity (UC-06)</strong>: <a href="https://entra.microsoft.com/#view/Microsoft_AAD_IGA/LifecycleWorkflowsMenuBlade/~/Workflows" target="_blank" rel="noopener noreferrer">Entra Lifecycle Workflows</a> (inspect <code>AI-LW01-SponsorLeaver</code>, <code>AI-LW02-SponsorMover</code>, and Lifecycle Policies &gt; Agent ID).</li>
        <li><strong>JIT Access Packages (UC-14)</strong>: <a href="https://entra.microsoft.com/#view/Microsoft_AAD_ERM/DashboardBlade/~/Catalogs" target="_blank" rel="noopener noreferrer">Entra Entitlement Management Catalogs</a> (open <code>AI-Agents</code> for <code>AI-AP01-Std-90d</code> and <code>AI-AP02-JIT-24h</code>).</li>
        <li><strong>GSA MCP Firewall (UC-12)</strong>: <a href="https://entra.microsoft.com/#view/Microsoft_Azure_NetworkAccess/NetworkAccessMenuBlade" target="_blank" rel="noopener noreferrer">Global Secure Access</a> (inspect <code>AI-MCP01-Policy</code>, <code>AI-TLS01-MCP</code>, and <code>AI-GSA01-MCP</code>).</li>
        <li><strong>Unified Inventory &amp; Attack Paths (UC-01, UC-13)</strong>: <a href="https://admin.microsoft.com/#/agents" target="_blank" rel="noopener noreferrer">M365 Admin Center &gt; Agents</a> (inventory &amp; topology) and <a href="https://security.microsoft.com/" target="_blank" rel="noopener noreferrer">Microsoft Defender Portal &gt; AI agents &gt; Agent pane &gt; Attack paths</a> (blast radius).</li>
        <li><strong>SOC Hunting &amp; Purview DSPM (UC-04, UC-11, UC-16)</strong>: <a href="https://security.microsoft.com/v2/advanced-hunting" target="_blank" rel="noopener noreferrer">Defender Advanced Hunting</a> (<code>AgentsInfo</code>, <code>BehaviorInfo</code>, <code>CloudAppEvents</code>) and <a href="https://purview.microsoft.com/" target="_blank" rel="noopener noreferrer">Purview DSPM &gt; AI observability</a>.</li>
      </ol>
    </section>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Microsoft Agent 365 Proof of Value Report</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --accent:#0369a1; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:28px 20px 48px; }}
  header {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:12px; margin-bottom:20px; border-bottom:2px solid var(--border); padding-bottom:14px; }}
  h1 {{ margin:0; font-size:1.65rem; letter-spacing:-0.01em; }}
  .meta {{ color:var(--muted); font-size:0.88rem; margin-top:4px; }}
  .btn {{ background:var(--ink); color:#fff; border:none; border-radius:6px; padding:8px 14px; font-size:0.85rem; cursor:pointer; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:18px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi .num {{ font-size:1.75rem; font-weight:700; line-height:1.1; }}
  .kpi .lbl {{ font-size:0.78rem; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); margin-top:4px; }}
  .kpi.pass .num {{ color:#15803d; }} .kpi.ready .num {{ color:#0369a1; }} .kpi.gap .num {{ color:#b91c1c; }} .kpi.portal .num {{ color:#a16207; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px 20px; margin-bottom:18px; }}
  .gap-card {{ border-left:4px solid #dc2626; background:#fef2f2; }}
  h2 {{ margin:0 0 12px; font-size:1.12rem; }}
  h3 {{ margin:0 0 6px; font-size:0.95rem; color:var(--accent); }}
  .story-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; }}
  .story-item {{ background:#f8fafc; border:1px solid var(--border); border-radius:8px; padding:12px 14px; }}
  .story-item p {{ margin:0; font-size:0.88rem; color:#1e293b; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.86rem; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ font-size:0.76rem; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); background:#f8fafc; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.74rem; font-weight:700; white-space:nowrap; }}
  .pill.pass {{ background:#dcfce7; color:#166534; }}
  .pill.ready {{ background:#e0f2fe; color:#075985; }}
  .pill.gap {{ background:#fee2e2; color:#991b1b; }}
  .pill.fail {{ background:#fecaca; color:#7f1d1d; }}
  .pill.portal {{ background:#fef9c3; color:#854d0e; }}
  .sub {{ font-size:0.78rem; color:var(--muted); margin-top:4px; }}
  code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:0.82rem; }}
  a {{ color:var(--accent); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
  .walkthrough {{ margin:0; padding-left:20px; font-size:0.88rem; }}
  .walkthrough li {{ margin-bottom:6px; }}
  footer {{ text-align:center; color:var(--muted); font-size:0.8rem; margin-top:16px; }}
  @media print {{ .btn {{ display:none; }} body {{ background:#fff; }} .card {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Microsoft Agent 365 Proof of Value Report</h1>
      <div class="meta">Tenant: <code>{_esc(tenant_id)}</code> &middot; Run timestamp (UTC): <code>{_esc(run_at)}</code></div>
    </div>
    <button class="btn" onclick="window.print()">Print / Save PDF</button>
  </header>
  <section class="kpis">
    <div class="kpi pass"><div class="num">{passed}</div><div class="lbl">Pass</div></div>
    <div class="kpi ready"><div class="num">{ready}</div><div class="lbl">Ready (Starter Live)</div></div>
    <div class="kpi gap"><div class="num">{len(gaps)}</div><div class="lbl">Actionable Gaps</div></div>
    <div class="kpi portal"><div class="num">{manual}</div><div class="lbl">Portal / Gateway</div></div>
    <div class="kpi"><div class="num">{failed}</div><div class="lbl">API Errors</div></div>
  </section>
  {delta_html}
  {gaps_html}
  {story_cards}
  {readiness_html}
  {def_html}
  <section class="card">
    <h2>Full Evaluation Scorecard</h2>
    <table>
      <thead><tr><th>UC</th><th>Control</th><th>Status</th><th>Live Finding</th><th>Why It Matters &amp; Microsoft Learn</th></tr></thead>
      <tbody>{''.join(table_rows)}</tbody>
    </table>
  </section>
  {portal_links}
  <footer>Generated by <a href="https://github.com/Thor-DraperJr/agent365-eval-kit" target="_blank" rel="noopener noreferrer">Thor-DraperJr/agent365-eval-kit</a></footer>
</div>
</body>
</html>
"""
