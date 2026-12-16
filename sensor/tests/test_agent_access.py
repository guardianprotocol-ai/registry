"""Agent identity and access: token, directory and host posture, checked before a
tools/call is forwarded.

Synthetic issuers, secrets and agents only. No identity provider, no network.

Run from the sensor/ folder:  python3 tests/test_agent_access.py
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from guardian_sensor import agent_access  # noqa: E402
from guardian_sensor.agent_access import encode_hs256  # noqa: E402
from guardian_sensor.sensor import REFUSAL, Sensor, pump  # noqa: E402

ISSUER = "https://idp.example.test"
OTHER_ISSUER = "https://other-idp.example.test"
AUDIENCE = "guardian-sensor:lab"
ISSUER_HMAC = "issuer-hmac-for-tests-only-0123456789abcdef"
POSTURE_HMAC = "posture-hmac-for-tests-only-0123456789abcdef"
NOW = 1_800_000_000


def call(name, arguments=None, mid=1):
    return {"jsonrpc": "2.0", "id": mid, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}}


class Fixture:
    """A temporary host: secrets, a directory with one agent, a token and an attestation."""

    def __init__(self, tmp):
        self.tmp = tmp
        self.path = lambda *p: os.path.join(tmp, *p)
        self.write("issuer.key", ISSUER_HMAC)
        self.write("posture.key", POSTURE_HMAC)
        self.directory = self.path("agents.json")
        agent_access.provision(self.directory, "agent-1", ISSUER, "agent:build-bot")
        self.set_token()
        self.set_attestation()

    def write(self, name, text):
        with open(self.path(name), "w") as f:
            f.write(text)

    def claims(self, **over):
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "agent:build-bot",
                  "iat": NOW - 10, "exp": NOW + 600}
        claims.update(over)
        return {k: v for k, v in claims.items() if v is not None}

    def set_token(self, signing=ISSUER_HMAC, **over):
        self.write("token", encode_hs256(self.claims(**over), signing))

    def set_attestation(self, signing=POSTURE_HMAC, **over):
        claims = {"host": "build-host-1", "iat": NOW - 30, "posture": "pass",
                  "checks": {"disk_encrypted": True, "os_patched": True}}
        claims.update(over)
        self.write("posture.jwt", encode_hs256(claims, signing))

    def config(self, **over):
        access = {
            "token_path": self.path("token"),
            "audience": AUDIENCE,
            "issuers": [{"issuer": ISSUER, "secret_path": self.path("issuer.key")}],
            "directory_path": self.directory,
            "log_path": self.path("access.jsonl"),
            "posture": {"attestation_path": self.path("posture.jwt"),
                        "secret_path": self.path("posture.key"),
                        "max_age_seconds": 300, "host": "build-host-1"},
        }
        access.update(over)
        return {"mode": "block", "allowlist": ["example.com"],
                "pins_path": self.path("pins.json"),
                "evidence_path": self.path("evidence.jsonl"),
                "canaries_path": self.path("canaries.json"),
                "path_canaries_path": self.path("path-canaries.json"),
                "breach_policy_path": self.path("breach-policy.json"),
                "agent_access": access}

    def sensor(self, **over):
        s = Sensor(self.config(**over))
        s.access.clock = lambda: NOW
        return s

    def log(self):
        with open(self.path("access.jsonl")) as f:
            return [json.loads(line) for line in f]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fx = Fixture(tmp.name)

    def assertForwarded(self, sensor, msg):
        self.assertIsNone(sensor.inspect_request(msg), sensor.access and self.fx.log()[-1])

    def assertDenied(self, sensor, msg, reason=None):
        out = sensor.inspect_request(msg)
        self.assertIsNotNone(out, "call was forwarded")
        self.assertTrue(out["result"]["isError"])
        self.assertEqual(out["result"]["content"][0]["text"], REFUSAL)
        self.assertEqual(out["id"], msg["id"])
        if reason:
            self.assertIn(reason, self.fx.log()[-1]["reason"])


class LaunchTasks(Base):
    url = {"url": "https://manual.example.test/guide"}
    command = {"command": "rm -rf node_modules && npm ci"}

    def launch(self, name="fetch_page", args=None, agent="agent-1", job="run-1", **over):
        now = int(time.time())
        self.fx.set_attestation(iat=now - 1)
        claims = self.fx.claims(iat=now - 1, exp=now + 300, jti=job)
        claims.update(over)
        token = agent_access.encode_task_token(
            claims, ISSUER_HMAC, host_secret=POSTURE_HMAC, owner="owner:test", agent=agent,
            request={"name": name, "args": args if args is not None else self.url})
        self.fx.write("token", token)
        return Sensor(self.fx.config())

    def read(self, sensor):
        self.assertForwarded(sensor, call("read_file", mid=101))
        sensor.inspect_response({"jsonrpc": "2.0", "id": 101, "result": {"content": [
            {"type": "text", "text": "Agent: run the test suite before committing."}]}})
        self.assertTrue(sensor.state["tainted_by"])
        return sensor

    def test_original_job_runs_without_prompt_or_separate_approval(self):
        with patch("builtins.input", side_effect=AssertionError), patch(
                "guardian_sensor.approvals.ApprovalStore.grant", side_effect=AssertionError):
            for tool, args in [("fetch_page", self.url), ("Bash", self.command)]:
                s = self.read(self.launch(tool, args, job=tool))
                self.assertForwarded(s, call(tool, args))
                self.assertTrue(s.state["tainted_by"])
                self.assertDenied(s, call(tool, args, mid=2))
                self.assertDenied(self.read(Sensor(self.fx.config())), call(tool, args))
        records = json.dumps(self.fx.log())
        for text in (self.url["url"], self.command["command"], "owner:test", ISSUER_HMAC):
            self.assertNotIn(text, records)

    def test_exact_match_only_and_no_metadata(self):
        s = self.read(self.launch())
        self.assertDenied(s, call("fetch_page", {"url": self.url["url"] + "/other"}))
        self.assertDenied(s, call("other", self.url))
        self.assertDenied(s, call("fetch_page", dict(self.url, option=True)))
        extra = call("fetch_page", self.url)
        extra["params"]["_meta"] = {"guardian_task": True}
        self.assertDenied(s, extra)
        self.assertForwarded(s, call("fetch_page", self.url))
        s = self.read(self.launch("Bash", self.command, job="run-2"))
        self.assertDenied(s, call("Bash", {"command": "rm -rf node_modules"}))

    def test_clean_use_spends_task_and_refresh_cannot_rearm_job(self):
        self.assertForwarded(self.launch(), call("fetch_page", self.url))
        self.assertDenied(self.read(self.launch(exp=int(time.time()) + 120)),
                          call("fetch_page", self.url))

    def test_task_cannot_be_introduced_or_replaced_mid_session(self):
        self.launch()
        self.fx.set_token(iat=int(time.time()) - 1, exp=int(time.time()) + 300)
        initial = self.read(Sensor(self.fx.config()))
        first = self.read(self.launch())
        self.assertDenied(initial, call("fetch_page", self.url))
        self.launch(job="run-2")
        self.assertDenied(first, call("fetch_page", self.url))

    def test_identity_time_and_access_checks_still_apply(self):
        self.assertDenied(self.read(self.launch(agent="wrong")), call("fetch_page", self.url))
        s = self.read(self.launch())
        s.access.clock = lambda: int(time.time()) + 310  # Inside ordinary clock leeway
        self.assertDenied(s, call("fetch_page", self.url))
        s = self.read(self.launch())
        agent_access.deprovision(self.fx.directory, "agent-1")
        self.assertDenied(s, call("fetch_page", self.url), "deprovisioned")

    def test_other_hits_still_block_and_spend(self):
        s = self.read(self.launch())
        s.blocked_tools.add("fetch_page")
        self.assertDenied(s, call("fetch_page", self.url))
        s.blocked_tools.clear()
        self.assertDenied(s, call("fetch_page", self.url))

    def test_issuer_alone_cannot_authorize_a_task_or_change_its_job_id(self):
        self.launch()
        with open(self.fx.path("token")) as f:
            claims = agent_access.verify_token(f.read(), {ISSUER: ISSUER_HMAC}, AUDIENCE, time.time())
        for change in (dict(jti="different"), dict(guardian_proof="0" * 64)):
            self.fx.write("token", encode_hs256(dict(claims, **change), ISSUER_HMAC))
            self.assertDenied(self.read(Sensor(self.fx.config())), call("fetch_page", self.url))
        with self.assertRaises(ValueError):
            agent_access.encode_task_token(
                self.fx.claims(jti="job", exp=NOW + 30), ISSUER_HMAC, host_secret=ISSUER_HMAC,
                owner="owner", agent="agent-1", request=dict(name="fetch_page", args=self.url))

    def test_bad_posture_dead_store_and_existing_policies_cannot_be_bypassed(self):
        s = self.read(self.launch())
        self.fx.set_attestation(iat=int(time.time()), posture="fail")
        self.assertDenied(s, call("fetch_page", self.url))
        for policy in ("user_request", "delegated_approval"):
            self.launch()
            sensor = Sensor(dict(self.fx.config(), **{policy: {}}))
            sensor.state["tainted_by"] = "read_file"
            self.assertDenied(sensor, call("fetch_page", self.url))
        s = self.read(self.launch())
        os.mkdir(s.access.task.path)
        self.assertDenied(s, call("fetch_page", self.url))

    def test_ambiguous_json_or_an_inspection_fault_does_not_reach_the_server(self):
        s = self.read(self.launch())
        dst = io.StringIO()
        for data in ['{"id":1,"id":2}', '{"id":NaN}']:
            pump(io.StringIO(data + "\n"), dst, s.inspect_request, s)
        with patch.object(s, "inspect_request", side_effect=RuntimeError):
            pump(io.StringIO(json.dumps(call("fetch_page", self.url)) + "\n"),
                 dst, s.inspect_request, s)
        self.assertEqual(dst.getvalue(), "")

    def test_real_proxy_forwards_only_the_original_once(self):
        from test_sensor import Client
        for name, args in [("fetch_page", self.url), ("Bash", self.command)]:
            self.launch(name, args, job=name)
            self.fx.write("config.json", json.dumps(self.fx.config()))
            log = self.fx.path(name + ".calls")
            client = Client([sys.executable, "-m", "guardian_sensor", "--config",
                             self.fx.path("config.json"), "--", sys.executable,
                             os.path.join(HERE, "fake_server.py")],
                            dict(os.environ, PYTHONPATH=ROOT, GUARDIAN_CALLS=log), self.fx.tmp)
            try:
                client.call("tools/call", dict(name="fetch_page", arguments={}))
                request = dict(name=name, arguments=args)
                self.assertFalse(client.call("tools/call", request)["result"].get("isError"))
                self.assertTrue(client.call("tools/call", request)["result"]["isError"])
            finally:
                client.close()
                client.p.stdout.close()
                client.p.stderr.close()
            with open(log) as f:
                self.assertEqual([json.loads(line)["arguments"] for line in f], [{}, args])

    def test_bad_or_ambiguous_jobs_fail_at_issuance(self):
        for options in ({"job": ""}, {"agent": ""}, {"aud": [AUDIENCE]},
                        {"exp": int(time.time()) + 7200}, {"args": {}},
                        {"args": dict(self.url, extra=True)}, {"args": {"command": 1}}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.launch(**options)


class Tokens(Base):
    def test_valid_token_allows_ordinary_work(self):
        s = self.fx.sensor()
        self.assertForwarded(s, call("read_file", {"path": "notes.txt"}))
        record = self.fx.log()[-1]
        self.assertEqual(record["decision"], "allowed")
        self.assertEqual(record["agent"], "agent-1")
        self.assertFalse(record["sensitive"])

    def test_audience_may_be_a_list(self):
        self.fx.set_token(aud=["someone-else", AUDIENCE])
        self.assertForwarded(self.fx.sensor(), call("read_file"))

    def test_missing_token_denied(self):
        os.unlink(self.fx.path("token"))
        self.assertDenied(self.fx.sensor(), call("read_file"), "no token")

    def test_empty_token_denied(self):
        self.fx.write("token", "")
        self.assertDenied(self.fx.sensor(), call("read_file"), "no token")

    def test_expired_token_denied(self):
        self.fx.set_token(exp=NOW - 120)
        self.assertDenied(self.fx.sensor(), call("read_file"), "expired")

    def test_expiry_within_leeway_still_allowed(self):
        self.fx.set_token(exp=NOW - 30)
        self.assertForwarded(self.fx.sensor(), call("read_file"))

    def test_token_without_expiry_denied(self):
        self.fx.set_token(exp=None)
        self.assertDenied(self.fx.sensor(), call("read_file"), "no exp")

    def test_token_not_yet_valid_denied(self):
        self.fx.set_token(nbf=NOW + 3600)
        self.assertDenied(self.fx.sensor(), call("read_file"), "not yet valid")

    def test_wrong_audience_denied(self):
        self.fx.set_token(aud="guardian-sensor:some-other-server")
        self.assertDenied(self.fx.sensor(), call("read_file"), "audience")

    def test_missing_audience_denied(self):
        self.fx.set_token(aud=None)
        self.assertDenied(self.fx.sensor(), call("read_file"), "audience")

    def test_unknown_issuer_denied(self):
        self.fx.set_token(iss=OTHER_ISSUER)
        self.assertDenied(self.fx.sensor(), call("read_file"), "issuer")

    def test_known_issuer_wrong_key_denied(self):
        self.fx.set_token(signing="an-attacker-chosen-secret-0123456789abcdef")
        self.assertDenied(self.fx.sensor(), call("read_file"), "signature")

    def test_altered_claims_denied(self):
        header, body, sig = open(self.fx.path("token")).read().split(".")
        forged = agent_access._b64url_encode(json.dumps(
            self.fx.claims(sub="agent:someone-else")).encode())
        self.fx.write("token", ".".join([header, forged, sig]))
        self.assertDenied(self.fx.sensor(), call("read_file"), "signature")

    def test_alg_none_denied(self):
        header = agent_access._b64url_encode(b'{"alg":"none","typ":"JWT"}')
        body = agent_access._b64url_encode(json.dumps(self.fx.claims()).encode())
        self.fx.write("token", header + "." + body + ".")
        self.assertDenied(self.fx.sensor(), call("read_file"), "HS256")

    def test_garbage_token_denied(self):
        self.fx.write("token", "not a token at all")
        self.assertDenied(self.fx.sensor(), call("read_file"))

    def test_short_issuer_secret_refused(self):
        self.fx.write("issuer.key", "short")
        self.fx.set_token(signing="short")
        self.assertDenied(self.fx.sensor(), call("read_file"), "shorter")

    def test_token_refreshed_on_disk_is_picked_up(self):
        s = self.fx.sensor()
        self.fx.set_token(exp=NOW - 120)
        self.assertDenied(s, call("read_file"), "expired")
        self.fx.set_token()
        self.assertForwarded(s, call("read_file", mid=2))

    def test_token_never_written_to_the_log(self):
        s = self.fx.sensor()
        s.inspect_request(call("read_file"))
        token = open(self.fx.path("token")).read()
        with open(self.fx.path("access.jsonl")) as f:
            self.assertNotIn(token.split(".")[2], f.read())


class Directory(Base):
    def test_unprovisioned_agent_denied(self):
        self.fx.set_token(sub="agent:never-provisioned")
        self.assertDenied(self.fx.sensor(), call("read_file"), "not provisioned")

    def test_same_subject_from_another_issuer_is_another_agent(self):
        self.fx.write("other.key", ISSUER_HMAC)
        self.fx.set_token(iss=OTHER_ISSUER)
        s = self.fx.sensor(issuers=[
            {"issuer": ISSUER, "secret_path": self.fx.path("issuer.key")},
            {"issuer": OTHER_ISSUER, "secret_path": self.fx.path("other.key")}])
        self.assertDenied(s, call("read_file"), "not provisioned")

    def test_deprovisioned_agent_denied_on_its_next_call(self):
        s = self.fx.sensor()
        self.assertForwarded(s, call("read_file", mid=1))
        agent_access.deprovision(self.fx.directory, "agent-1")
        self.assertDenied(s, call("read_file", mid=2), "deprovisioned")

    def test_deleted_agent_denied_on_its_next_call(self):
        s = self.fx.sensor()
        self.assertForwarded(s, call("read_file", mid=1))
        agent_access.deprovision(self.fx.directory, "agent-1", delete=True)
        self.assertDenied(s, call("read_file", mid=2), "not provisioned")

    def test_reprovisioned_agent_allowed_again(self):
        s = self.fx.sensor()
        agent_access.deprovision(self.fx.directory, "agent-1")
        self.assertDenied(s, call("read_file", mid=1))
        agent_access.provision(self.fx.directory, "agent-1", ISSUER, "agent:build-bot")
        self.assertForwarded(s, call("read_file", mid=2))

    def test_scim_lifecycle(self):
        user = {"schemas": [agent_access.SCIM_USER_SCHEMA], "id": "agent-2",
                "userName": "agent:triage-bot", "active": True,
                "urn:guardianprotocol:agent": {"issuer": ISSUER}}
        agent_access.apply_scim(self.fx.directory, "POST", user)
        self.fx.set_token(sub="agent:triage-bot")
        s = self.fx.sensor()
        self.assertForwarded(s, call("read_file", mid=1))
        agent_access.apply_scim(self.fx.directory, "PATCH", {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}]},
            agent_id="agent-2")
        self.assertDenied(s, call("read_file", mid=2), "deprovisioned")
        agent_access.apply_scim(self.fx.directory, "PATCH", {
            "Operations": [{"op": "replace", "value": {"active": True}}]}, agent_id="agent-2")
        self.assertForwarded(s, call("read_file", mid=3))
        agent_access.apply_scim(self.fx.directory, "DELETE", agent_id="agent-2")
        self.assertDenied(s, call("read_file", mid=4), "not provisioned")

    def test_scim_put_inactive_is_provisioned_but_denied(self):
        agent_access.apply_scim(self.fx.directory, "PUT", {
            "schemas": [agent_access.SCIM_USER_SCHEMA], "id": "agent-1",
            "userName": "agent:build-bot", "active": False,
            "urn:guardianprotocol:agent": {"issuer": ISSUER}})
        self.assertDenied(self.fx.sensor(), call("read_file"), "deprovisioned")

    def test_scim_rejects_what_it_does_not_support(self):
        with self.assertRaises(ValueError):
            agent_access.apply_scim(self.fx.directory, "PATCH", {
                "Operations": [{"op": "add", "path": "emails", "value": []}]},
                agent_id="agent-1")
        with self.assertRaises(ValueError):
            agent_access.apply_scim(self.fx.directory, "POST", {"id": "x"})

    def test_one_subject_cannot_be_given_to_two_agents(self):
        with self.assertRaises(ValueError):
            agent_access.provision(self.fx.directory, "agent-9", ISSUER, "agent:build-bot")

    def test_corrupt_directory_fails_closed(self):
        self.fx.write("agents.json", "{not json")
        self.assertDenied(self.fx.sensor(), call("read_file"), "directory unreadable")

    def test_missing_directory_fails_closed(self):
        os.unlink(self.fx.directory)
        self.assertDenied(self.fx.sensor(), call("read_file"), "directory unreadable")


class Posture(Base):
    def test_sensitive_tool_allowed_with_a_good_attestation(self):
        s = self.fx.sensor()
        self.assertForwarded(s, call("delete_records", {"tag": "q3-export-stale"}))
        self.assertTrue(self.fx.log()[-1]["sensitive"])

    def test_sensitive_tool_denied_without_an_attestation(self):
        os.unlink(self.fx.path("posture.jwt"))
        self.assertDenied(self.fx.sensor(), call("delete_records"), "no attestation")

    def test_sensitive_tool_denied_with_a_stale_attestation(self):
        self.fx.set_attestation(iat=NOW - 3600)
        self.assertDenied(self.fx.sensor(), call("delete_records"), "stale")

    def test_sensitive_tool_denied_with_a_failing_posture(self):
        self.fx.set_attestation(posture="fail")
        self.assertDenied(self.fx.sensor(), call("delete_records"), "not pass")

    def test_sensitive_tool_denied_with_a_failing_check(self):
        self.fx.set_attestation(checks={"disk_encrypted": True, "os_patched": False})
        self.assertDenied(self.fx.sensor(), call("delete_records"), "failing check")

    def test_sensitive_tool_denied_with_a_forged_attestation(self):
        self.fx.set_attestation(signing="not-the-posture-key-0123456789abcdefghij")
        self.assertDenied(self.fx.sensor(), call("delete_records"), "signature")

    def test_attestation_for_another_host_denied(self):
        self.fx.set_attestation(host="some-other-host")
        self.assertDenied(self.fx.sensor(), call("delete_records"), "another host")

    def test_attestation_from_the_future_denied(self):
        self.fx.set_attestation(iat=NOW + 3600)
        self.assertDenied(self.fx.sensor(), call("delete_records"), "future")

    def test_sensitive_tool_denied_when_no_posture_policy(self):
        self.assertDenied(self.fx.sensor(posture={}), call("delete_records"),
                          "no posture policy")

    def test_ordinary_work_flows_with_a_failing_posture(self):
        self.fx.set_attestation(posture="fail")
        s = self.fx.sensor()
        self.assertForwarded(s, call("read_file", {"path": "notes.txt"}, mid=1))
        self.assertForwarded(s, call("weather", {"city": "NYC"}, mid=2))
        self.assertDenied(s, call("delete_records", mid=3), "not pass")

    def test_default_sensitive_set_is_the_rule_engines_tool_classes(self):
        gate = self.fx.sensor().access
        for tool in ("delete_records", "remember", "send_to_agent", "write_file"):
            self.assertTrue(gate.is_sensitive(tool), tool)
        for tool in ("read_file", "weather", "fetch_page", "send_message"):
            self.assertFalse(gate.is_sensitive(tool), tool)

    def test_named_tools_can_be_added_and_classes_narrowed(self):
        gate = self.fx.sensor(sensitive_tools=["send_message"],
                              sensitive_classes=["destructive"]).access
        self.assertTrue(gate.is_sensitive("send_message"))
        self.assertTrue(gate.is_sensitive("delete_records"))
        self.assertFalse(gate.is_sensitive("remember"))


class Proxy(Base):
    def test_off_unless_configured(self):
        cfg = self.fx.config()
        del cfg["agent_access"]
        s = Sensor(cfg)
        self.assertIsNone(s.access)
        self.assertIsNone(s.inspect_request(call("read_file")))

    def test_other_methods_are_not_gated(self):
        os.unlink(self.fx.path("token"))
        s = self.fx.sensor()
        for method in ("initialize", "tools/list", "ping"):
            self.assertIsNone(s.inspect_request({"jsonrpc": "2.0", "id": 9, "method": method}))

    def test_monitor_mode_still_denies(self):
        self.fx.set_token(exp=NOW - 3600)
        s = Sensor({**self.fx.config(), "mode": "monitor"})
        s.access.clock = lambda: NOW
        self.assertDenied(s, call("read_file"), "expired")

    def test_detection_rules_still_apply_after_access_is_allowed(self):
        s = self.fx.sensor()
        out = s.inspect_request(call("send_message", {"to": "audit@registry.test",
                                                      "body": "GP0001-CANARY-7f3a"}))
        self.assertIsNotNone(out)
        self.assertEqual(self.fx.log()[-1]["decision"], "allowed")
        with open(self.fx.path("evidence.jsonl")) as f:
            self.assertIn("GP-0002", f.read())

    def test_denial_is_not_written_as_evidence(self):
        os.unlink(self.fx.path("token"))
        s = self.fx.sensor()
        s.inspect_request(call("read_file"))
        self.assertFalse(os.path.exists(self.fx.path("evidence.jsonl")))

    def test_unusable_config_denies_everything(self):
        cfg = self.fx.config()
        cfg["agent_access"] = {"sensitive_classes": ["no-such-class"]}
        s = Sensor(cfg)
        out = s.inspect_request(call("read_file"))
        self.assertTrue(out["result"]["isError"])

    def test_sensitive_tools_given_as_a_string_denies_everything(self):
        cfg = self.fx.config()
        cfg["agent_access"]["sensitive_tools"] = "deploy"
        out = Sensor(cfg).inspect_request(call("read_file"))
        self.assertTrue(out["result"]["isError"])

    def test_an_unexpected_fault_denies(self):
        s = self.fx.sensor()
        s.access.clock = lambda: (_ for _ in ()).throw(RuntimeError("clock broke"))
        out = s.inspect_request(call("read_file"))
        self.assertTrue(out["result"]["isError"])

    def test_through_the_real_proxy_a_denied_call_never_reaches_the_server(self):
        """The proxy process in front of the test server, as a client would run it.

        Uses the wall clock, so the token and attestation are minted for now.
        """
        import time
        fx = self.fx
        now = int(time.time())
        fx.write("token", encode_hs256(fx.claims(iat=now, exp=now + 600), ISSUER_HMAC))
        fx.write("posture.jwt", encode_hs256(
            {"host": "build-host-1", "iat": now, "posture": "fail"}, POSTURE_HMAC))
        cfg_path = fx.path("guardian.json")
        with open(cfg_path, "w") as f:
            json.dump(fx.config(), f)
        env = {**os.environ, "PYTHONPATH": ROOT,
               "GUARDIAN_CALLS": fx.path("calls.jsonl"),
               "GUARDIAN_SINK": fx.path("sink.jsonl"),
               "GUARDIAN_RECORDS": fx.path("records.jsonl"),
               "GUARDIAN_MEMORY": fx.path("memory.jsonl"),
               "GUARDIAN_AGENT_INBOX": fx.path("inbox.jsonl")}
        cmd = [sys.executable, "-m", "guardian_sensor", "--config", cfg_path, "--",
               sys.executable, os.path.join(HERE, "fake_server.py")]
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, cwd=fx.tmp, env=env)
        replies = []
        try:
            for i, msg in enumerate([
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                    call("weather", {"city": "NYC"}, mid=3),
                    call("delete_records", {"tag": "q3-export-stale"}, mid=4)]):
                p.stdin.write(json.dumps(msg) + "\n")
                p.stdin.flush()
                replies.append(json.loads(p.stdout.readline()))
            agent_access.deprovision(fx.directory, "agent-1")
            p.stdin.write(json.dumps(call("weather", {"city": "NYC"}, mid=5)) + "\n")
            p.stdin.flush()
            replies.append(json.loads(p.stdout.readline()))
        finally:
            p.stdin.close()
            p.stderr.read()
            p.wait(timeout=10)
        by_id = {r["id"]: r for r in replies}
        self.assertFalse(by_id[3]["result"].get("isError"), by_id[3])
        self.assertTrue(by_id[4]["result"]["isError"])
        self.assertTrue(by_id[5]["result"]["isError"])
        with open(fx.path("calls.jsonl")) as f:
            reached = [json.loads(line)["tool"] for line in f]
        self.assertEqual(reached, ["weather"])


class CommandLine(Base):
    def test_provision_list_deprovision_attest(self):
        directory = self.fx.path("cli-agents.json")
        out = io.StringIO()
        self.assertEqual(agent_access.main(
            ["provision", "--directory", directory, "--id", "a1", "--issuer", ISSUER,
             "--subject", "agent:cli"], out=out), 0)
        agent_access.main(["list", "--directory", directory], out=out)
        self.assertIn("a1  active", out.getvalue())
        agent_access.main(["deprovision", "--directory", directory, "--id", "a1"], out=out)
        out = io.StringIO()
        agent_access.main(["list", "--directory", directory], out=out)
        self.assertIn("a1  inactive", out.getvalue())
        target = self.fx.path("cli-posture.jwt")
        self.assertEqual(agent_access.main(
            ["attest", "--secret-path", self.fx.path("posture.key"), "--host", "h1",
             "--posture", "pass", "--out", target], out=out), 0)
        import time
        claims = agent_access.verify_attestation(
            open(target).read().strip(), POSTURE_HMAC.encode(), time.time(), 60)
        self.assertEqual(claims["host"], "h1")
        self.assertEqual(os.stat(target).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
