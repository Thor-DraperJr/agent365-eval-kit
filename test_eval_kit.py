#!/usr/bin/env python3
"""Offline unit tests for agent365-eval-kit (zero live tenant or network calls)."""
from __future__ import annotations
import json
from pathlib import Path

import unittest
from unittest import mock

import bulk_assign_owners
import deploy_baseline_policies
import eval_a365
import graph_auth
import requests
import otel_probe
import pov_controls
import report_html


class _FakeResponse:
    def __init__(self, status_code: int, payload=None, headers: dict | None = None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = "" if payload is None else "ok"

    def json(self):
        return self._payload


class GraphAuthTests(unittest.TestCase):
    def test_graph_request_retries_on_429_with_retry_after(self):
        responses = [
            _FakeResponse(429, {"error": "throttled"}, headers={"Retry-After": "1"}),
            _FakeResponse(200, {"value": [{"id": "a1"}]}),
        ]
        with mock.patch.object(graph_auth._SESSION, "request", side_effect=responses) as req_mock, \
             mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
            res = graph_auth.graph_request("GET", "https://graph.microsoft.com/beta/test", {}, retries=3)
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["body"], {"value": [{"id": "a1"}]})
        self.assertEqual(req_mock.call_count, 2)
        sleep_mock.assert_called_once_with(1)

    def test_graph_batch_retries_only_throttled_subrequests(self):
        calls: list[list[str]] = []

        def fake_graph_request(method, url, headers, json_body=None, **kwargs):
            assert json_body is not None
            req_ids = [r["id"] for r in json_body["requests"]]
            calls.append(req_ids)
            if len(calls) == 1:
                return {
                    "status": 200,
                    "body": {
                        "responses": [
                            {"id": "r1", "status": 200, "body": {"value": [{"id": "u1"}]}},
                            {"id": "r2", "status": 429, "headers": {"Retry-After": "1"}, "body": {"error": "busy"}},
                        ]
                    },
                }
            return {
                "status": 200,
                "body": {
                    "responses": [
                        {"id": "r2", "status": 200, "body": {"value": []}},
                    ]
                },
            }

        reqs = [
            {"id": "r1", "method": "GET", "url": "/servicePrincipals/1/owners"},
            {"id": "r2", "method": "GET", "url": "/servicePrincipals/2/owners"},
        ]
        with mock.patch.object(graph_auth, "graph_request", side_effect=fake_graph_request), \
             mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
            res = graph_auth.graph_batch(reqs, {}, max_workers=1)

        self.assertEqual(calls, [["r1", "r2"], ["r2"]])
        self.assertEqual(res["r1"]["status"], 200)
        self.assertEqual(res["r2"]["status"], 200)
        sleep_mock.assert_called_once_with(1)

    def test_graph_batch_retries_only_missing_reads_and_preserves_completed_items(self):
        reqs = [
            {"id": "read", "method": "GET", "url": "/agents/1"},
            {"id": "done", "method": "GET", "url": "/agents/2"},
            {"id": "write", "method": "POST", "url": "/agents/3/owners/$ref"},
            {"id": "delete", "method": "DELETE", "url": "/agents/4"},
        ]
        responses = [
            {"status": 200, "body": {"responses": [{"id": "done", "status": 200, "body": {"id": "2"}}]}},
            {"status": 200, "body": {"responses": [{"id": "read", "status": 200, "body": {"id": "1"}}]}},
        ]
        with mock.patch.object(graph_auth, "graph_request", side_effect=responses) as req_mock, \
             mock.patch.object(graph_auth.time, "sleep"):
            res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=2)
        self.assertEqual([r["id"] for r in req_mock.call_args_list[1].args[3]["requests"]], ["read"])
        self.assertEqual(res["done"], {"status": 200, "body": {"id": "2"}})
        self.assertEqual(res["read"], {"status": 200, "body": {"id": "1"}})
        self.assertEqual(res["write"], {"status": 0, "body": "Missing batch sub-response; unsafe to retry POST"})
        self.assertEqual(res["delete"], {"status": 0, "body": "Missing batch sub-response; unsafe to retry DELETE"})

    def test_graph_batch_does_not_replay_writes_after_transport_errors(self):
        reqs = [{"id": "write", "method": "POST", "url": "/agents/1/owners/$ref"}]
        for failure in (requests.Timeout("request timed out"), _FakeResponse(503, {"error": "unavailable"}), _FakeResponse(504, {"error": "timeout"})):
            with self.subTest(failure=failure), \
                 mock.patch.object(graph_auth._SESSION, "request", side_effect=[failure, _FakeResponse(200, {"responses": [{"id": "write", "status": 204}]})]) as req_mock, \
                 mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
                res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=3)
            self.assertEqual(req_mock.call_count, 1)
            sleep_mock.assert_not_called()
            self.assertEqual(res["write"]["status"], 0 if isinstance(failure, Exception) else failure.status_code)
            self.assertIs(res["write"]["retry_safe"], False)

    def test_graph_batch_subrequest_retries_explicit_mutation_throttle_only(self):
        reqs = [{"id": "write", "method": "POST", "url": "/agents/1/owners/$ref"}]
        for status in (503, 504):
            with self.subTest(status=status), mock.patch.object(graph_auth, "graph_request", return_value={"status": 200, "body": {"responses": [{"id": "write", "status": status}]}}) as req_mock, \
                 mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
                res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=3)
            self.assertEqual(res["write"], {"status": status, "body": None, "retry_safe": False})
            self.assertEqual(req_mock.call_count, 1)
            sleep_mock.assert_not_called()
        responses = [{"status": 200, "body": {"responses": [{"id": "write", "status": 429, "headers": {"Retry-After": "1"}}]}},
                     {"status": 200, "body": {"responses": [{"id": "write", "status": 204}]}}]
        with mock.patch.object(graph_auth, "graph_request", side_effect=responses) as req_mock, \
             mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
            res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=3)
        self.assertEqual(res["write"]["status"], 204)
        self.assertEqual(req_mock.call_count, 2)
        sleep_mock.assert_called_once_with(1)

    def test_graph_batch_read_transport_retries_preserve_safe_behavior(self):
        reqs = [{"id": "read", "method": "GET", "url": "/agents/1"}]
        responses = [_FakeResponse(503, {"error": "unavailable"}), _FakeResponse(200, {"responses": [{"id": "read", "status": 200}]})]
        with mock.patch.object(graph_auth._SESSION, "request", side_effect=responses) as req_mock, \
             mock.patch.object(graph_auth.time, "sleep") as sleep_mock:
            res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=3)
        self.assertEqual(req_mock.call_count, 2)
        sleep_mock.assert_called_once_with(1)
        self.assertEqual(res["read"]["status"], 200)

    def test_graph_batch_ignores_unrecognized_responses_and_handles_missing_envelope(self):
        reqs = [{"id": "read", "method": "GET", "url": "/agents/1"}]
        malformed = [
            {}, {"responses": None}, {"responses": {}}, {"responses": [None]},
            {"responses": [{"id": "other", "status": 200}, {"id": "read", "status": "invalid"}]},
        ]
        for body in malformed:
            with self.subTest(body=body), mock.patch.object(graph_auth, "graph_request", return_value={"status": 200, "body": body}) as req_mock, \
                 mock.patch.object(graph_auth.time, "sleep"):
                res = graph_auth.graph_batch(reqs, {}, max_workers=1, retries=2)
            self.assertEqual(res, {"read": {"status": 0, "body": "Missing batch sub-response"}})
            self.assertEqual(req_mock.call_count, 2)

    def test_graph_get_all_preserves_items_on_invalid_later_page(self):
        for invalid in ({"error": "unexpected"}, {"value": None}, ["unexpected"]):
            with self.subTest(invalid=invalid), mock.patch.object(graph_auth, "graph_request", side_effect=[
                {"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": "https://graph.microsoft.com/page2"}},
                {"status": 200, "body": invalid},
            ]) as req_mock:
                res = graph_auth.graph_get_all("https://graph.microsoft.com/page1", {}, max_pages=3)
            self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}], "truncated": True, "last_error_status": 200}})
            self.assertEqual(req_mock.call_count, 2)

    def test_graph_get_all_preserves_initial_invalid_shape(self):
        for invalid in ({"error": "unexpected"}, {"value": None}, ["unexpected"]):
            with self.subTest(invalid=invalid), mock.patch.object(graph_auth, "graph_request", return_value={"status": 200, "body": invalid}):
                self.assertEqual(graph_auth.graph_get_all("https://graph.microsoft.com/page1", {}), {"status": 200, "body": invalid})

    def test_graph_get_all_detects_repeated_next_link_without_extra_request(self):
        url = "https://graph.microsoft.com/page1"
        next_url = "https://graph.microsoft.com/page2"
        responses = [
            {"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": next_url}},
            {"status": 200, "body": {"value": [{"id": "a2"}], "@odata.nextLink": url}},
        ]
        with mock.patch.object(graph_auth, "graph_request", side_effect=responses) as req_mock:
            res = graph_auth.graph_get_all(url, {}, max_pages=10)
        self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}, {"id": "a2"}], "truncated": True}})
        self.assertEqual(req_mock.call_count, 2)

    def test_graph_get_all_keeps_page_cap_and_later_http_error(self):
        url = "https://graph.microsoft.com/page1"
        next_url = "https://graph.microsoft.com/page2"
        first = {"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": next_url}}
        with mock.patch.object(graph_auth, "graph_request", return_value=first) as req_mock:
            res = graph_auth.graph_get_all(url, {}, max_pages=1)
        self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}], "truncated": True}})
        self.assertEqual(req_mock.call_count, 1)
        with mock.patch.object(graph_auth, "graph_request", side_effect=[first, {"status": 403, "body": {"error": "forbidden"}}]):
            res = graph_auth.graph_get_all(url, {}, max_pages=3)
        self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}], "truncated": True, "last_error_status": 403}})

    def test_graph_get_all_rejects_non_string_next_link_without_extra_request(self):
        url = "https://graph.microsoft.com/page1"
        with mock.patch.object(graph_auth, "graph_request", return_value={"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": ["bad"]}}) as req_mock:
            res = graph_auth.graph_get_all(url, {}, max_pages=3)
        self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}], "truncated": True, "last_error_status": 200}})
        self.assertEqual(req_mock.call_count, 1)

    def test_graph_get_all_rejects_falsy_non_string_links_after_successful_pages(self):
        url = "https://graph.microsoft.com/page1"
        next_url = "https://graph.microsoft.com/page2"
        for invalid in ([], {}, False, 0):
            with self.subTest(invalid=invalid), mock.patch.object(graph_auth, "graph_request", side_effect=[
                {"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": next_url}},
                {"status": 200, "body": {"value": [{"id": "a2"}], "@odata.nextLink": invalid}},
            ]) as req_mock:
                res = graph_auth.graph_get_all(url, {}, max_pages=10)
            self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}, {"id": "a2"}], "truncated": True, "last_error_status": 200}})
            self.assertEqual(req_mock.call_count, 2)

    def test_graph_get_all_returns_complete_collections_without_truncation(self):
        url = "https://graph.microsoft.com/page1"
        next_url = "https://graph.microsoft.com/page2"
        for final_link in ({}, {"@odata.nextLink": None}):
            with self.subTest(final_link=final_link), mock.patch.object(graph_auth, "graph_request", side_effect=[
                {"status": 200, "body": {"value": [{"id": "a1"}], "@odata.nextLink": next_url}},
                {"status": 200, "body": {"value": [], **final_link}},
            ]):
                res = graph_auth.graph_get_all(url, {}, max_pages=10)
            self.assertEqual(res, {"status": 200, "body": {"value": [{"id": "a1"}]}})

    def test_classify_origin_maps_platforms(self):
        self.assertEqual(graph_auth.classify_origin({"displayName": "HR Copilot Studio Bot"}), "Copilot Studio")
        self.assertEqual(graph_auth.classify_origin({"displayName": "SOC", "tags": ["SecurityCopilot"]}), "Security Copilot")
        self.assertEqual(graph_auth.classify_origin({"displayName": "Foundry Analyst"}), "Azure AI Foundry")
        self.assertEqual(graph_auth.classify_origin({"displayName": "Custom Ops Agent"}), "Custom Blueprint / Other")


class BulkAssignOwnersTests(unittest.TestCase):
    def test_audit_uses_batch_reuses_sponsors_and_does_not_misclassify_errors(self):
        agents = [
            {"id": "a1", "displayName": "Copilot Studio Helper", "agentIdentityBlueprintId": "bp1"},
            {"id": "a2", "displayName": "Foundry Worker", "agentIdentityBlueprintId": "bp2"},
            {"id": "a3", "displayName": "Errored Agent", "agentIdentityBlueprintId": "bp2"},
        ]
        bps = {"bp1": "Copilot BP", "bp2": "Foundry BP"}

        def fake_batch(reqs, headers, **kwargs):
            # Exactly 2 GETs per agent (owners + sponsors), never a 3rd GET for cosponsor group
            self.assertEqual(len(reqs), len(agents) * 2)
            return {
                "o0": {"status": 200, "body": {"value": [{"id": "u1"}]}},
                "s0": {"status": 200, "body": {"value": [{"id": "grp-1"}]}},
                "o1": {"status": 200, "body": {"value": []}},
                "s1": {"status": 200, "body": {"value": [{"id": "u2"}]}},
                "o2": {"status": 403, "body": {"error": "forbidden"}},
                "s2": {"status": 500, "body": {"error": "server"}},
            }

        with mock.patch.object(bulk_assign_owners, "graph_batch", side_effect=fake_batch):
            res = bulk_assign_owners.audit_agent_assignments(agents, bps, {}, cosponsor_group_id="grp-1")

        self.assertEqual([a["id"] for a in res["missing_owner"]], ["a2"])
        self.assertEqual(res["missing_sponsor"], [])
        self.assertEqual([a["id"] for a in res["missing_cosponsor_group"]], ["a2"])
        self.assertEqual(len(res["errors"]), 2)
        self.assertEqual({e["agent_id"] for e in res["errors"]}, {"a3"})

    def test_apply_assignments_batches_posts_and_reports_failures(self):
        a1 = {"id": "a1", "displayName": "Agent One"}
        a2 = {"id": "a2", "displayName": "Agent Two"}
        captured: list[dict] = []

        def fake_batch(reqs, headers, **kwargs):
            captured.extend(reqs)
            return {
                "wo0": {"status": 204, "body": {}},
                "ws0": {"status": 204, "body": {}},
                "wg0": {"status": 400, "body": {"error": "already exists"}},
            }

        with mock.patch.object(bulk_assign_owners, "graph_batch", side_effect=fake_batch):
            out = bulk_assign_owners.apply_assignments(
                missing_owner=[a1],
                missing_sponsor=[a2],
                missing_cosponsor_group=[a2],
                headers={},
                target_user_id="user-1",
                cosponsor_group_id="grp-1",
            )

        self.assertEqual(len(captured), 3)
        self.assertEqual(captured[0]["url"], "/servicePrincipals/a1/owners/$ref")
        self.assertEqual(captured[1]["url"], "/servicePrincipals/a2/microsoft.graph.agentIdentity/sponsors/$ref")
        self.assertEqual(captured[2]["body"]["@odata.id"], "https://graph.microsoft.com/v1.0/groups/grp-1")
        self.assertEqual(out["succeeded"], 2)
        self.assertEqual(len(out["failed"]), 1)
        self.assertEqual(out["failed"][0]["status"], 400)

    def test_export_audit_csv_writes_owned_and_ownerless_rows(self):
        import csv
        import os
        import tempfile

        agents = [
            {"id": "a1", "displayName": "Owned Agent", "accountEnabled": True, "createdDateTime": "2026-12-01T00:00:00Z", "agentIdentityBlueprintId": "bp1"},
            {"id": "a2", "displayName": "Ownerless Agent", "accountEnabled": True, "createdDateTime": "2026-12-02T00:00:00Z", "agentIdentityBlueprintId": "bp1"},
        ]
        bps = {"bp1": "Custom BP"}
        fake_res = {
            "o0": {"status": 200, "body": {"value": [{"id": "u1", "userPrincipalName": "alice@example.com"}]}},
            "s0": {"status": 200, "body": {"value": [{"id": "u1", "userPrincipalName": "alice@example.com"}]}},
            "o1": {"status": 200, "body": {"value": []}},
            "s1": {"status": 200, "body": {"value": []}},
        }
        with mock.patch.object(bulk_assign_owners, "graph_batch", return_value=fake_res):
            audit = bulk_assign_owners.audit_agent_assignments(agents, bps, {})

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "agents.csv")
            count = bulk_assign_owners.export_audit_csv(agents, path, audit["missing_owner"], audit["missing_sponsor"])
            self.assertEqual(count, 2)
            with open(path, newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        self.assertEqual(rows[0]["owners"], "alice@example.com")
        self.assertEqual(rows[0]["needs_owner"], "False")
        self.assertEqual(rows[1]["owners"], "")
        self.assertEqual(rows[1]["needs_owner"], "True")


class EvalA365Tests(unittest.TestCase):
    def test_defender_published_agent_and_mcp_control_coverage(self):
        report = {
            "UC-04_agentsInfoInstructionCoverage": {"status": 200, "body": {"results": [{"Platform": "Other", "Published": 12, "WithInstructions": 9, "MissingInstructions": 3, "WithEntra": 1}]}},
            "UC-04_agentsInfoMcpCoverage": {"status": 200, "body": {"results": [{"Name": "A", "Platform": "Copilot Studio", "MCPCount": 1, "GuardrailsKnown": 0, "GuardrailCount": {}}, {"Name": "B", "MCPCount": 2, "GuardrailsKnown": 1, "GuardrailCount": 0}, {"Name": "C", "MCPCount": 1, "GuardrailsKnown": True, "GuardrailCount": 3}]}},
        }
        coverage = eval_a365.agent_control_coverage(report)
        self.assertEqual((coverage['mcpAgents'], coverage['guardrailsUnknown'], coverage['guardrailsEmpty'], coverage['guardrailsPresent']), (3, 1, 1, 1))
        self.assertEqual(coverage['platforms'][0]['missingInstructions'], 3)
        self.assertFalse(coverage['mcpTruncated'])
        report['UC-04_agentsInfoMcpCoverage']['body']['results'] = [dict(report['UC-04_agentsInfoMcpCoverage']['body']['results'][0]) for _ in range(100)]
        capped = eval_a365.agent_control_coverage(report)
        self.assertTrue(capped['mcpTruncated'])
        report['UC-04_agentsInfoMcpCoverage']['body']['results'] = [dict(report['UC-04_agentsInfoMcpCoverage']['body']['results'][0]) for _ in range(3)]
        self.assertIsNone(coverage['agents'][0]['guardrailCount'])
        self.assertEqual(coverage['agents'][1]['guardrailCount'], 0)
        report['agentControlCoverage'] = coverage
        html = report_html.render_html('tenant', 'now', report, [], {})
        self.assertIn('Published Agent Instructions and MCP Guardrails', html)
        self.assertIn('human-in-the-loop', html)
        self.assertIn('Unknown', html)
        markdown = eval_a365.render_markdown('tenant', 'now', report, [])
        self.assertIn('guardrails explicitly empty: 1', markdown)
        self.assertIn('unknown: 1', markdown)
        report['UC-04_agentsInfoMcpCoverage'] = {'status': 403, 'body': {}}
        self.assertEqual(eval_a365.agent_control_coverage(report)['mcpStatus'], 403)

    def test_agent_ca_what_if_simulates_risks_without_policy_writes(self):
        calls = []
        def fake_call(method, url, headers, body):
            calls.append((method, url, body))
            risk = body['signInConditions']['agentIdRiskLevel']
            if risk == 'medium':
                return {'status': 403, 'body': {'error': {'code': 'Authorization_RequestDenied'}}}
            return {'status': 200, 'body': {'value': [
                {'id': 'ca', 'displayName': 'Agent policy', 'policyApplies': risk == 'high', 'analysisReasons': 'notSet' if risk == 'high' else 'agentIdRisk', 'state': 'enabledForReportingButNotEnforced', 'grantControls': {'builtInControls': ['block']}},
                {'id': 'other', 'displayName': 'Unrelated', 'policyApplies': True},
            ]}}
        with mock.patch.object(eval_a365, 'call', side_effect=fake_call):
            result = eval_a365.agent_ca_what_if('agent-sp', 'resource-app', {}, {'ca'})
        self.assertEqual([c[2]['signInConditions']['agentIdRiskLevel'] for c in calls], ['none', 'medium', 'high'])
        for method, url, body in calls:
            self.assertEqual((method, url), ('POST', 'https://graph.microsoft.com/beta/identity/conditionalAccess/evaluate'))
            self.assertEqual(body['signInIdentity'], {'@odata.type': '#microsoft.graph.agentSignIn', 'agentServicePrincipalId': 'agent-sp'})
            self.assertEqual(body['signInContext']['includeApplications'], ['resource-app'])
        self.assertFalse(result['scenarios']['none']['policies'][0]['applies'])
        self.assertTrue(result['scenarios']['high']['policies'][0]['applies'])
        self.assertEqual(result['scenarios']['medium']['status'], 403)
        self.assertEqual(len(result['scenarios']['high']['policies']), 1)
        report = {'agentCaWhatIf': result}
        self.assertIn('Conditional Access What If', eval_a365.render_markdown('tenant', 'now', report, []))
        self.assertIn('Conditional Access What If', report_html.render_html('tenant', 'now', report, [], {}))

    def test_analyze_agent_ca_coverage(self):
        policies = [
            {
                "displayName": "CA-Agent-Enforced",
                "state": "enabled",
                "conditions": {"clientApplications": {"includeAgentIdServicePrincipals": ["All"]}},
            },
            {
                "displayName": "CA-Agent-ReportOnly",
                "state": "enabledForReportingButNotEnforced",
                "conditions": {"agentIdRiskLevels": ["high"]},
            },
            {
                "displayName": "CA-Human-Only",
                "state": "enabled",
                "conditions": {"users": {"includeUsers": ["All"]}},
            },
        ]
        cov = eval_a365.analyze_agent_ca_coverage(policies)
        self.assertEqual(cov["total_ca_policies"], 3)
        self.assertEqual(cov["agent_ca_policies"], 2)
        self.assertEqual(cov["agent_ca_enforced"], 1)
        self.assertEqual(cov["agent_ca_report_only"], 1)

    def test_detect_agent_lifecycle_workflows_uses_batch_and_matches_sponsor_tasks(self):
        workflows = [
            {"id": "wf-1", "displayName": "Sponsor Leaver", "category": "leaver", "isEnabled": False},
            {"id": "wf-2", "displayName": "General Onboarding", "category": "joiner", "isEnabled": True},
            {"id": "wf-3", "displayName": "Errored Workflow", "category": "mover", "isEnabled": False},
        ]
        captured: list[dict] = []

        def fake_batch(reqs, headers, **kwargs):
            captured.extend(reqs)
            return {
                "wf0": {
                    "status": 200,
                    "body": {
                        "tasks": [
                            {"taskDefinitionId": "B8F4C3D5-9E7A-4B1C-8F2D-6A5E8B9C7F4A"},
                            {"taskDefinitionId": "00000000-0000-0000-0000-000000000000"},
                        ]
                    },
                },
                "wf1": {"status": 200, "body": {"tasks": [{"taskDefinitionId": "11111111-1111-1111-1111-111111111111"}]}},
                "wf2": {"status": 500, "body": {"error": "server"}},
            }

        with mock.patch.object(eval_a365, "graph_batch", side_effect=fake_batch):
            matched = eval_a365.detect_agent_lifecycle_workflows(workflows, {})

        self.assertEqual(len(captured), 3)
        self.assertEqual(captured[0]["url"], "/identityGovernance/lifecycleWorkflows/workflows/wf-1?$expand=tasks")
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["id"], "wf-1")
        self.assertEqual(matched[0]["matchedAgentTaskIds"], ["b8f4c3d5-9e7a-4b1c-8f2d-6a5e8b9c7f4a"])
        self.assertEqual(matched[0]["workflowRole"], "sponsor")

    def test_detect_agent_lifecycle_workflows_matches_owner_handoff_and_ignores_generic_hr(self):
        workflows = [
            {"id": "wf-owner", "displayName": "AI-LW03-OwnerLeaver", "description": "Agent technical owner leaves", "category": "leaver", "isEnabled": False},
            {"id": "wf-hr", "displayName": "Standard Employee Leaver", "description": "Notify manager of departure", "category": "leaver", "isEnabled": True},
        ]

        def fake_batch(reqs, headers, **kwargs):
            return {
                "wf0": {"status": 200, "body": {"tasks": [{"taskDefinitionId": "52853a3e-f4e5-4eb8-bb24-1ac09a1da935", "displayName": "Notify manager to reassign agent ownership"}]}},
                "wf1": {"status": 200, "body": {"tasks": [{"taskDefinitionId": "52853a3e-f4e5-4eb8-bb24-1ac09a1da935", "displayName": "Notify manager before last day"}]}},
            }

        with mock.patch.object(eval_a365, "graph_batch", side_effect=fake_batch):
            matched = eval_a365.detect_agent_lifecycle_workflows(workflows, {})

        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["id"], "wf-owner")
        self.assertEqual(matched[0]["workflowRole"], "owner")
        self.assertEqual(matched[0]["matchedAgentTaskIds"], ["52853a3e-f4e5-4eb8-bb24-1ac09a1da935"])

    def test_audit_agents_separates_owner_and_sponsor_errors_in_scorecard(self):
        agents = [
            {"id": "a1", "displayName": "Agent One"},
            {"id": "a2", "displayName": "Agent Two"},
        ]
        batch_responses = {
            "o0": {"status": 403, "body": {"error": "forbidden"}},
            "s0": {"status": 200, "body": {"value": [{"id": "u1"}]}},
            "r0": {"status": 200, "body": {"value": []}},
            "o1": {"status": 200, "body": {"value": []}},
            "s1": {"status": 200, "body": {"value": [{"id": "grp-1", "@odata.type": "#microsoft.graph.group"}]}},
            "r1": {"status": 200, "body": {"value": []}},
        }
        with mock.patch.object(eval_a365, "get_graph_role_name_map", return_value=(200, {})), \
             mock.patch.object(eval_a365, "graph_batch", return_value=batch_responses):
            audit = eval_a365.audit_agents(agents, {})

        self.assertEqual(audit["owner_errors"], 1)
        self.assertEqual(audit["sponsor_errors"], 0)
        self.assertEqual(audit["missing_owner_count"], 1)
        self.assertEqual(audit["missing_sponsor_count"], 0)
        self.assertEqual(audit["group_cosponsor_count"], 1)

        report = {
            "UC-01_agentIdentities": {"status": 200, "body": {"value": agents}},
            "UC-01_agentBlueprints": {"status": 200, "body": {"value": []}},
            "agentRiskAudit": audit,
        }
        rows = {r[0]: r for r in eval_a365.build_scorecard_rows(report)}
        self.assertEqual(rows["UC-02"][2], "PASS")
        self.assertEqual(rows["UC-09"][2], "NO PERMISSION")
        self.assertIn("HTTP 403", rows["UC-09"][3])

    def test_scorecard_rows_ordered_by_four_agent365_pillars_and_surfaces_agentsinfo_hygiene(self):
        report = {
            "UC-04_defenderHunting": {"status": 200, "body": {"results": [{"AlertCount": 2}]}},
            "UC-04_incidents": {"status": 200, "body": {"value": [{"id": "i1"}]}},
            "UC-04_agentsInfoPlatforms": {"status": 200, "body": {"results": [{"Platform": "CopilotStudio", "Agents": 3}]}},
            "UC-04_agentsInfoRisks": {"status": 200, "body": {"results": []}},
            "UC-04_agentsInfoNoInstructions": {
                "status": 200,
                "body": {"results": [{"Name": "Unbounded Bot", "Platform": "CopilotStudio", "PublishedStatus": "Published"}]},
            },
            "UC-04_agentsInfoEndpoints": {
                "status": 200,
                "body": {"results": [{"Name": "Legacy Hook", "Platform": "Custom", "Endpoints": "http://api.example.internal/hook"}]},
            },
        }
        rows = eval_a365.build_scorecard_rows(report)
        self.assertEqual(len(rows), 20)
        self.assertEqual([r[0] for r in rows], list(eval_a365.UC_ORDER))
        pillars_seen = [report_html.UC_PILLARS[r[0]] for r in rows]
        self.assertEqual(
            [pillars_seen[0], pillars_seen[4], pillars_seen[10], pillars_seen[18]],
            ["Management", "Governance", "Security", "Business Value"],
        )
        uc04 = next(r for r in rows if r[0] == "UC-04")
        self.assertEqual(uc04[2], "PASS")
        self.assertIn("1 Entra-backed published w/o instructions", uc04[3])
        self.assertIn("1 non-HTTPS endpoints", uc04[3])


class ReportHtmlTests(unittest.TestCase):
    def test_render_html_reflects_enforced_agent_ca_and_escapes_tenant_metadata(self):
        report = {
            "UC-01_agentIdentities": {"status": 200, "body": {"value": []}},
            "UC-01_agentBlueprints": {"status": 200, "body": {"value": []}},
            "UC-04_agentsInfoRisks": {"status": 200, "body": {"results": [{"RiskTitle": "Dormant agent", "Count": None}]}},
            "UC-04_agentsInfoNoInstructions": {
                "status": 200,
                "body": {"results": [{"Name": "Unbounded Bot", "Platform": "CopilotStudio", "EntraAgentID": "ag-1", "PublishedStatus": "Published"}]},
            },
            "UC-04_agentsInfoEndpoints": {
                "status": 200,
                "body": {"results": [{"Name": "Legacy Hook", "Platform": "Custom", "Endpoints": "http://api.example.internal/hook"}]},
            },
            "agentRiskAudit": {"total": 1, "missing_owner_count": 0, "missing_sponsor_count": 0, "group_cosponsor_count": 1},
            "agentCaCoverage": {
                "total_ca_policies": 2,
                "agent_ca_policies": 2,
                "agent_ca_enforced": 2,
                "agent_ca_report_only": 0,
                "names": ["AI-CA01-HighRisk", "AI-CA02-MedHighRisk"],
            },
            "caReportOnlySummary": {"signInsSampled": 10, "totalWouldBlock": 0, "policies": []},
        }
        rows = [("UC-03", "Agent Conditional Access", "PASS", "2 agent CA policies (2 enforced, 0 report-only)")]
        html_out = report_html.render_html("<script>x</script>", "2026-12-16T13:30:00Z", report, rows, eval_a365.UC_WHY)
        self.assertIn("<td class=\"muted\">Enforced</td>", html_out)
        self.assertIn("2 ENFORCED", html_out)
        self.assertNotIn("<script>x</script>", html_out)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", html_out)
        self.assertIn("Published Agents Missing Instructions", html_out)
        self.assertIn("INSECURE HTTP", html_out)
        self.assertIn("tr class='pillar-row'", html_out)


class DeployBaselinePoliciesTests(unittest.TestCase):
    def test_deploy_lifecycle_workflows_creates_sponsor_and_owner_templates(self):
        created: list[dict] = []

        def fake_req(method, url, headers, body=None):
            if method == "POST":
                created.append(body)
                return 201, {"id": f"id-{len(created)}"}
            return 200, {"value": []}

        with (
            mock.patch.object(deploy_baseline_policies, "find_by_name", return_value=[]),
            mock.patch.object(deploy_baseline_policies, "req", side_effect=fake_req),
        ):
            deploy_baseline_policies.deploy_lifecycle_workflows({}, "AI-Pilot", apply=True)

        names = [wf["displayName"] for wf in created]
        self.assertEqual(
            names,
            [
                "AI-LW01-SponsorLeaver",
                "AI-LW02-SponsorMover",
                "AI-LW03-OwnerLeaver",
                "AI-LW04-OwnerMover",
            ],
        )
        owner_leaver = created[2]
        owner_mover = created[3]
        self.assertEqual(owner_leaver["executionConditions"]["trigger"]["offsetInDays"], -7)
        self.assertEqual(owner_leaver["tasks"][0]["taskDefinitionId"], "52853a3e-f4e5-4eb8-bb24-1ac09a1da935")
        self.assertEqual(owner_mover["tasks"][0]["taskDefinitionId"], "aab41899-9972-422a-9d97-f626014578b7")

    def test_deploy_lifecycle_workflows_scopes_owner_workflows_to_group_id(self):
        created: list[dict] = []

        def fake_req(method, url, headers, body=None):
            if method == "POST":
                created.append(body)
                return 201, {"id": f"id-{len(created)}"}
            return 200, {"value": []}

        with (
            mock.patch.object(deploy_baseline_policies, "find_by_name", return_value=[]),
            mock.patch.object(deploy_baseline_policies, "req", side_effect=fake_req),
        ):
            deploy_baseline_policies.deploy_lifecycle_workflows(
                {}, "AI-Pilot", apply=True, owner_group_id="11111111-2222-3333-4444-555555555555"
            )

        self.assertEqual(
            created[0]["executionConditions"]["scope"]["rule"],
            "department eq 'AI-Pilot'",
        )
        self.assertEqual(
            created[2]["executionConditions"]["scope"]["rule"],
            "memberOf/any(g:g/id eq '11111111-2222-3333-4444-555555555555')",
        )
        self.assertEqual(
            created[3]["executionConditions"]["scope"]["rule"],
            "memberOf/any(g:g/id eq '11111111-2222-3333-4444-555555555555')",
        )

    def test_req_delegates_to_shared_graph_request(self):
        with mock.patch.object(
            deploy_baseline_policies,
            "graph_request",
            return_value={"status": 201, "body": {"id": "pol-1"}},
        ) as gr_mock:
            st, data = deploy_baseline_policies.req("POST", "https://graph.microsoft.com/beta/test", {"Authorization": "Bearer x"}, {"name": "p"})
        self.assertEqual((st, data), (201, {"id": "pol-1"}))
        gr_mock.assert_called_once()

    def test_deploy_gsa_mcp_templates_uses_paginated_lookup_and_skips_existing(self):
        pages = [
            {"status": 200, "body": {"value": [{"id": "m1", "name": deploy_baseline_policies.MCP_POL_NAME}]}},
            {"status": 200, "body": {"value": [{"id": "t1", "name": deploy_baseline_policies.TLS_POL_NAME}]}},
            {"status": 200, "body": {"value": [{"id": "p1", "name": deploy_baseline_policies.GSA_PROF_NAME, "state": "disabled"}]}},
        ]
        with mock.patch.object(deploy_baseline_policies, "graph_get_all", side_effect=pages) as get_all_mock, \
             mock.patch.object(deploy_baseline_policies, "req") as req_mock:
            deploy_baseline_policies.deploy_gsa_mcp_templates({}, apply=True)
        self.assertEqual(get_all_mock.call_count, 3)
        req_mock.assert_not_called()


class OtelProbeTests(unittest.TestCase):
    def test_interpret_trace_response_flags_rejected_sinks_even_when_rejected_spans_zero(self):
        body = {
            "partialSuccess": {"rejectedSpans": 0},
            "results": [
                {
                    "sinks": {
                        "flashpoint": {"status": "rejected", "reason": "tenant_not_licensed"},
                        "sentinel": {"status": "not_routed", "reason": "disabled"},
                    }
                }
            ],
        }
        verdict, notes = otel_probe.interpret_trace_response(200, body)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertIn("tenant_not_licensed", verdict)
        self.assertIn("flashpoint=rejected (tenant_not_licensed)", notes)

    def test_run_otel_probe_uses_shared_graph_request(self):
        responses = [
            {"status": 200, "body": {"enabled": True}},
            {
                "status": 200,
                "body": {
                    "partialSuccess": {"rejectedSpans": 0},
                    "results": [{"sinks": {"flashpoint": {"status": "sent"}}}],
                },
            },
        ]
        with mock.patch.object(otel_probe, "graph_request", side_effect=responses) as gr_mock:
            report = otel_probe.run_otel_probe("tenant-1", "agent-1", {"Authorization": "Bearer x"})
        self.assertEqual(gr_mock.call_count, 2)
        self.assertTrue(report["eligibility"]["verdict"].startswith("PASS"))
        self.assertTrue(report["otlp_trace_probe"]["verdict"].startswith("PASS"))
        self.assertEqual(report["otlp_trace_probe"]["sinks"], ["flashpoint=sent"])


class PovControlsTests(unittest.TestCase):
    def test_run_sponsor_gate_passes_on_400_and_cleans_up_on_gap(self):
        with mock.patch.object(
            pov_controls,
            "graph_request",
            return_value={"status": 400, "body": {"error": {"message": "No sponsor specified"}}},
        ):
            res_pass = pov_controls.run_sponsor_gate("bp-1", {}, cleanup_delay_s=0)
        self.assertTrue(res_pass["passed"])

        calls = [
            {"status": 201, "body": {"id": "sp-leak"}},
            {"status": 204, "body": {}},
        ]
        with mock.patch.object(pov_controls, "graph_request", side_effect=calls) as gr_mock:
            res_gap = pov_controls.run_sponsor_gate("bp-1", {}, cleanup_delay_s=0)
        self.assertFalse(res_gap["passed"])
        self.assertEqual(res_gap["verdict"], "GAP")
        self.assertEqual(res_gap["cleanup_status"], 204)
        self.assertEqual(gr_mock.call_args_list[1].args[:2], ("DELETE", f"{pov_controls.BETA}/servicePrincipals/sp-leak"))

    def test_run_kill_switch_always_deletes_sandbox_even_when_disable_fails(self):
        calls = [
            {"status": 201, "body": {"id": "sp-sandbox"}},
            {"status": 403, "body": "<html>Forbidden</html>"},
            {"status": 204, "body": {}},
        ]
        with mock.patch.object(pov_controls, "graph_request", side_effect=calls) as gr_mock:
            with self.assertRaises(RuntimeError):
                pov_controls.run_kill_switch("bp-1", "user-1", {}, poll_delay_s=0)
        self.assertEqual(gr_mock.call_args_list[-1].args[:2], ("DELETE", f"{pov_controls.BETA}/servicePrincipals/sp-sandbox"))

    def test_run_otel_proof_handles_non_json_error_body(self):
        with mock.patch.object(
            pov_controls,
            "graph_request",
            return_value={"status": 502, "body": "<html>Bad Gateway</html>"},
        ):
            res = pov_controls.run_otel_proof("tenant-1", "client-1", {})
        self.assertEqual(res["http_status"], 502)
        self.assertTrue(res["verdict"].startswith("FAIL"))


class WorkbookTemplateTests(unittest.TestCase):
    def test_governance_workbook_json_is_valid_and_sanitized(self):
        wb_path = Path(__file__).resolve().parent / "workbooks" / "agent365-governance-workbook.json"
        raw = wb_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(data.get("version"), "Notebook/1.0")
        kql_items = [i for i in data.get("items", []) if i.get("type") == 3]
        self.assertGreaterEqual(len(kql_items), 6)
        combined_kql = "\n".join(i["content"]["query"] for i in kql_items)
        for table in ("AgentsInfo", "CloudAppEvents", "BehaviorInfo", "AlertInfo"):
            self.assertIn(table, combined_kql)
        self.assertIn("isempty(Instructions)", combined_kql)
        self.assertIn("isnotempty(Endpoints)", combined_kql)
        self.assertNotIn("onmicrosoft.com", raw.lower())
        self.assertNotIn("subscriptions/", raw.lower())


if __name__ == "__main__":
    unittest.main()
