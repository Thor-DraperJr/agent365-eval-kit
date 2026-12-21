# Agent 365 best practices and PoV coverage

## Start here

Microsoft recommends an agent registry, clear ownership, and basic observability as the foundation; then add data protection and lifecycle controls.[1] Microsoft’s maturity model identifies inventory/ownership gaps, afterthought monitoring, unvalidated security posture, and unmanaged usage/cost as common anti-patterns.[10] These are Microsoft’s observations, not a measured claim about your tenant.

## Identify and deploy

1. Registry and accountability: discover agents and verify owner and sponsor assignments. The kit already identifies agent identities and missing assignments; `bulk_assign_owners.py` supports explicit, opt-in assignment. Microsoft 365 admin center separately governs registry visibility and lifecycle actions.[8][9] Entra recommends assigning sponsor and owner at creation.[11]
2. Observability: verify real agent, inference and tool telemetry, not just sink acceptance. The kit already separates real Defender events from optional synthetic OTel and from Sentinel/Purview evidence. Use the Agent 365 SDK for custom agents; inventory and telemetry differ by platform.[13][16]
3. Agent policy baseline: verify default and custom policies; do not treat a template as proof of deployed enforcement. The kit already deploys optional report-only Conditional Access, draft/disabled lifecycle workflows and GSA starter policies. Agent 365 default templates can require additional configuration. Entra policy requires Entra authentication at runtime; template changes affect new activations, not already-approved agents.[2][11] Use `--what-if-agent-id <agent-service-principal-object-id>` to simulate none, medium and high agent risk without signing in or changing policy; add `--what-if-resource-app-id` for a resource other than Microsoft Graph. The endpoint is Graph beta preview, and a simulated report-only block is not live traffic blocking.[17]
4. MCP tool boundary: register supported servers, review approvals and consent separately, and scope connected gateways. The kit currently inspects GSA MCP policies and reports Defender activity. The new Defender `AgentsInfo` section surfaces MCP-connected published agents and whether guardrail metadata is known. Supported MCP servers can govern individual tools; gateway discovery is not proof of all direct calls or every connected component.[4][5]
5. Published agent instructions and blast radius: Defender recommends detailed instructions, restricted allowed MCP tools for indirect prompt-injection exposure, and human-in-the-loop control for high-autonomy agents with privileged write access. The kit reports published agents missing instructions when Entra-backed and adds platform coverage plus MCP/guardrail metadata. An empty or missing field is not proof of missing controls; known guardrail objects do not prove human review. Configuration is a platform/agent-owner change, not an automatic kit write.[3][16]
6. Real-time security: the Defender default rule audits; custom enabled rules block matching actions. The kit reports `BehaviorInfo` and does not equate no records with disabled protection. Real-time protection currently supports Foundry agents, Copilot Studio agents, and Agent 365 Tooling Servers, with platform-specific scope. Configure in the Defender portal and test only through an approved safe path; do not enable broad production blocking as a PoV default.[6]
7. Purview and SharePoint: audit is automatically enabled for Agent 365 instances; DLP and several other capabilities require explicit agent inclusion or additional configuration. SharePoint template prerequisites include a report or setting in the SharePoint admin center and a Microsoft 365 Copilot license. The kit currently reads sensitivity labels and eDiscovery cases; it does not claim that these prove DLP, DSPM, or audit delivery. Encrypted content requires agent-specific `VIEW` and `EXTRACT` rights when that policy applies; newly created Agent 365 content does not automatically inherit labels.[2][14]
8. Lifecycle and catalog controls: use ownership, ownerless-agent rules, stale publish-request handling and supported tool approval flows. Some settings are platform-specific: for example, the owner reassignment rule is documented for Agent Builder. The kit’s Entra lifecycle and ownership controls are distinct from M365 admin center bulk rules.[7][8]

## Demo tenant and safe rollout

1. Read-only demo validation: use the existing scoped Graph application to collect `AgentsInfo` platform instruction coverage and MCP guardrail metadata. Do not modify production, policies or connected MCP services merely to improve a score.
2. Existing safe deployment paths: report-only Conditional Access, draft/disabled lifecycle workflows and disabled GSA profile templates. Review their scope and prerequisites before applying them. No blanket license, role, network or policy change is implied.
3. Next implementation: add a tenant-supplied, private tool classification for privileged write actions and a reviewer-supplied human-in-the-loop attestation; neither should be invented from MCP counts. Keep Defender portal configuration and Purview agent inclusion separately verified and never mark them passing from a default template.
4. Governance rule and tool registry management can be portal-only or preview, depending on the current tenant and integration. The kit does not claim to deploy those merely because their documentation exists.[2][4] Agent management rules have platform-specific support.[7]

## Sources

[1] https://learn.microsoft.com/en-us/microsoft-agent-365/guidance/govern-agents-support-innovation
[2] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/policy-template
[3] https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-indicators-recommendations
[4] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/manage-tools-gateway
[5] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-tools-overview
[6] https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-real-time-protection
[7] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-settings
[8] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-actions
[9] https://learn.microsoft.com/en-us/microsoft-agent-365/admin/agent-registry-overview
[10] https://learn.microsoft.com/en-us/agents/adoption-maturity-model/maturity-model-security-governance
[11] https://learn.microsoft.com/en-us/entra/agent-id/best-practices-agent-id
[13] https://learn.microsoft.com/en-us/microsoft-agent-365/developer/observability
[14] https://learn.microsoft.com/en-us/purview/ai-agent-365
[16] https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-inventory
[17] https://learn.microsoft.com/en-us/graph/api/conditionalaccessroot-evaluate?view=graph-rest-beta
