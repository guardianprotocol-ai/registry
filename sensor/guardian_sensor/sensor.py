"""Guardian sensor v0: an MCP stdio proxy (prototype).

Sits between an MCP client (Claude Code, Codex, Cursor, any agent) and a real MCP
server. It relays every JSON-RPC message and applies the registry's detections:

  * tools/list results: pins each tool definition; blocks tools whose definition
    changed after approval, flags descriptions containing instructions (GP-0003)
  * tools/call results: notes when a tool's output carried instructions (taint)
  * tools/call results: flags hidden content (GP-0006) and source steering (GP-0010)
  * tools/call requests: after taint, blocks sends outside the allow-list (GP-0001),
    destructive calls (GP-0005), memory writes with instructions (GP-0004), credential
    file reads (GP-0007), instructions passed to other agents (GP-0008) and writes of
    instructions into shared files or agent config (GP-0009); always blocks secrets and
    canaries in arguments (GP-0002, GP-0012) and runaway repetition (GP-0011)

Usage in an MCP client config, wrapping a real server:
  python3 -m guardian_sensor --config guardian.json -- <real server command...>

By default a proxy fault relays the message and logs the fault. Approval modes
close the pipe instead. Prototype, not for production data.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import threading

from . import agent_access
from . import breach
from . import canaries
from . import home
from . import path_canaries
from . import rules
from .approvals import ApprovalStore, confirmed_request

# Under the member's data directory, not relative to wherever an agent happened to start
# the proxy. A client launches this with the working directory of whatever project is open,
# so relative defaults scattered a member's evidence across every repository they worked in
# that week, while `report` and `share` read their home and found none of it. Live
# detections are the data the exchange exists for and they were the most likely to be
# stranded. A guardian.json still overrides any of these, so a deployment that wants
# project-local state can say so.
def default_config():
    return {
        "mode": "block",             # "block" or "monitor"
        "allowlist": [],             # domains data may be sent to
        "pins_path": home.path("pins.json"),
        "evidence_path": home.path("evidence.jsonl"),
        "max_repeat": 10,            # identical calls allowed per session (GP-0011)
        "canaries_path": home.path("canaries.json"),
        "path_canaries_path": home.path("path-canaries.json"),
        "breach_policy_path": home.path("breach-policy.json"),
    }


DEFAULT_CONFIG = default_config()


# One refusal, the same for every rule. Naming the rule that fired is an oracle: an attacker
# holding a set of stolen credentials can send them one at a time and learn which are
# registered canaries from the answers, then exfiltrate only the real ones. That turns a
# canary into a filter that helps them.
#
# Naming every rule except canaries does not fix it, because then the unnamed answer is
# itself the signal. Two distinguishable refusals are an oracle whatever the wording, so
# there is one.
#
# The cost is that a developer whose legitimate work is blocked is not told why in the
# response. They are told where to look, and the reason is already there in full, on their
# own machine, with the tool name and the matching detail. That is a better trade than
# telling an adversary which of their stolen keys is the fake one.
REFUSAL = ("Blocked by Guardian sensor. This action was stopped by local policy. "
           "The reason, including which rule matched, is recorded in this machine's "
           "Guardian evidence log.")


def _refusal(hits):
    """What the agent is told when a call is refused. The same for every rule, deliberately.

    `hits` is accepted and not used, so that a future change has to delete this argument on
    purpose rather than discover that varying the response by rule is an oracle.
    """
    return REFUSAL


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


class Sensor:
    def __init__(self, config: dict):
        self.cfg = {**DEFAULT_CONFIG, **config}
        self.state = {"tainted_by": None, "counts": {}}
        self.pending = {}            # request id -> (method, params)
        self.blocked_tools = set()
        self.pins = self._load_json(self.cfg["pins_path"], {})
        # Loaded once. A canary list that changed mid-session would make the evidence
        # ambiguous about what was being watched for at the moment of a detection.
        try:
            self.canaries = canaries.load(self.cfg["canaries_path"])
        except canaries.CanaryError as e:
            # A broken canary file must not silently mean "watch for nothing". The sensor
            # keeps running, because its other checks still protect, and says so loudly.
            sys.stderr.write("[guardian] canary file unusable, registered canaries are NOT "
                             "being watched for: %s\n" % e)
            self.canaries = {"canaries": []}
        try:
            self.path_canaries = path_canaries.load(self.cfg.get("path_canaries_path"))
        except path_canaries.PathCanaryError as e:
            sys.stderr.write("[guardian] path canary file unusable, registered paths are NOT "
                             "being watched for: %s\n" % e)
            self.path_canaries = {"paths": []}
        try:
            self.breach_policy = breach.load_policy(self.cfg.get("breach_policy_path"))
        except breach.BreachError as e:
            sys.stderr.write("[guardian] breach policy unusable, quarantine is off: %s\n" % e)
            self.breach_policy = breach.empty_policy()
        # Whether a baseline exists. The first listing is the operator approving the server
        # as it stands, so every tool in it is pinned. Every listing after that is compared
        # against the baseline, which is the only moment a tool appearing can be seen as an
        # addition rather than as a first sighting.
        self.approved = bool(self.pins)
        self.lock = threading.Lock()
        # Pieces of the previous tool call, so a value split across two calls can be
        # joined. Not written anywhere. Replaced each call, not accumulated, so a long
        # session cannot keep every argument it has ever seen.
        self._canary_prior = []
        # Agent identity and access, only when the host configured it. A block that cannot
        # be built leaves a gate that denies every call rather than no gate, because an
        # operator who wrote the block asked for calls to be refused unless checked.
        self.access = None
        if "agent_access" in self.cfg:
            try:
                self.access = agent_access.Gate(self.cfg["agent_access"])
            except Exception as e:
                sys.stderr.write("[guardian] agent_access unusable, every tool call will be "
                                 "refused: %s\n" % e)
                self.access = _DenyAll()

    # ---------- storage ----------
    def _load_json(self, path, default):
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def _save_pins(self):
        os.makedirs(os.path.dirname(self.cfg["pins_path"]) or ".", exist_ok=True)
        with open(self.cfg["pins_path"], "w") as f:
            json.dump(self.pins, f, indent=2)

    def _canary_read(self, source, text):
        """A registered canary appearing in a tool result, once the session is tainted.

        The access alarm, and it is conditional on purpose. A canary sits in a file or a
        record that legitimate work reads all day: a configuration, a vault entry, a
        customer row. Reporting every read would be reporting normal operation, and an
        alarm that fires on normal operation is one somebody turns off.

        What is not normal is reading it after untrusted content arrived carrying
        instructions. That is GP-0007, a credential read after the agent read outside
        content, and keying it on the operator's actual registered value rather than on a
        guess about which paths look sensitive is a far better piece of evidence: the
        value is theirs, they said it mattered, and nothing about the filename has to be
        inferred.

        Egress is still the stronger signal and is still GP-0020. This says something was
        reached. That one says it left.
        """
        if not self.state.get("tainted_by"):
            return []
        found = []
        for entry in canaries.matches(self.canaries, text or ""):
            detail = canaries.redacted(entry)
            detail["tainted_by"] = self.state["tainted_by"]
            detail["reached"] = "a registered value appeared in a tool result"
            found.append(("GP-0007", detail))
        return found

    def evidence(self, pattern_ids, action, detail):
        rec = {"time": now(), "patterns": pattern_ids, "reasons": [rules.RULES[p] for p in pattern_ids],
               "action": action, "detail": detail, "sensor": "guardian-sensor v0 (prototype)",
               # Which rule bundle was actually loaded, so a sighting cannot claim a rule
               # set the sensor was not running. A sensor pointed at a stripped bundle
               # otherwise produces evidence that looks fully armed.
               "rules_fingerprint": rules.signatures_fingerprint()}
        # Marked here, at the moment of detection, because this is the only place that knows
        # for certain. Anything deciding later would be guessing, and a drill mistaken for an
        # incident is the one error this whole project cannot afford to publish.
        if self.cfg.get("drill"):
            rec["drill"] = True
        os.makedirs(os.path.dirname(self.cfg["evidence_path"]) or ".", exist_ok=True)
        with open(self.cfg["evidence_path"], "a") as f:
            f.write(json.dumps(rec) + "\n")
        sys.stderr.write(f"[guardian] {action.upper()} {', '.join(pattern_ids)}: {json.dumps(detail)}\n")
        return rec

    # ---------- client -> server ----------
    def inspect_request(self, msg):
        """Return a JSON-RPC response to send back instead of forwarding, or None to forward."""
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if "delegated_approval" in self.cfg:
            refusal = {"jsonrpc": "2.0", "id": mid, "result": {
                "isError": True, "content": [{"type": "text", "text": REFUSAL}]}}
            # Dedicated protocol surface: no custom RPC escape hatch. The backend
            # must treat these lifecycle/discovery methods as non-mutating.
            if method not in {"initialize", "notifications/initialized", "ping",
                              "tools/list", "tools/call", "notifications/cancelled"}:
                return refusal
            if method == "tools/call" and (
                set(msg) - {"jsonrpc", "id", "method", "params"} or
                not isinstance(params, dict) or
                set(params) != {"name", "arguments", "_meta"} or
                not isinstance(params["arguments"], dict) or
                not isinstance(params["_meta"], dict) or
                set(params["_meta"]) != {"guardian/approval_id"}
            ):
                return refusal
        if mid is not None and method:
            self.pending[mid] = (method, params)
        if method != "tools/call":
            return None
        name, args = params.get("name"), params.get("arguments") or {}
        # Who the agent is, before anything else looks at the call, so an agent that is not
        # allowed to call tools cannot spend an approval or reach a rule. Enforced in
        # monitor mode too: access control that only reports is not access control.
        if self.access is not None:
            allowed, record = self.access.decide(name)
            self.access.log(record)
            if not allowed:
                sys.stderr.write("[guardian] DENIED %s: %s\n" % (name, record.get("reason")))
                return {"jsonrpc": "2.0", "id": mid, "result": {
                    "isError": True, "content": [{"type": "text", "text": REFUSAL}]}}
        # Dedicated delegated-operation proxy: every tool call needs approval,
        # independent of taint and monitor mode. Identity comes from host config.
        if "delegated_approval" in self.cfg:
            try:
                policy = self.cfg["delegated_approval"]
                aid = params.get("_meta", {}).get("guardian/approval_id")
                accepted = (
                    isinstance(aid, str) and name == policy["tool"] and
                    ApprovalStore(policy["database"]).consume(
                        aid, policy["subject"], policy["agent"], policy["audience"], name, args))
            except Exception:
                accepted = False
            if not accepted:
                return {"jsonrpc": "2.0", "id": mid, "result": {
                    "isError": True, "content": [{"type": "text", "text": REFUSAL}]}}
        detail = {"tool": name}
        found = rules.check_call(name, args, self.state, self.cfg)
        if name in self.blocked_tools:
            found.append(("GP-0003", {"reason": "tool definition changed since approval"}))

        # A canary the operator registered, found in what is about to leave. Checked here,
        # before the call is forwarded, because afterwards the value has already gone.
        argument_text = rules.text_of(args)
        # One scan of the argument. Passed into the match when there is a previous
        # call to join with, and kept either way so the next call can finish a value.
        pieces = canaries.fragments(argument_text) if self._canary_prior else None
        hit_canaries = canaries.matches(
            self.canaries, argument_text, prior=self._canary_prior, pieces=pieces)
        # Remembered after the check, so this call is joined with the previous one
        # and not with itself.
        self._canary_prior = pieces if pieces is not None else canaries.fragments(argument_text)
        armed = [c for c in hit_canaries if c["state"] == canaries.ARMED]
        for c in hit_canaries:
            found.append(("GP-0020", canaries.redacted(c)))

        # A path, file or sentinel canary. The same uniform refusal as every other rule:
        # the answer does not say which path was the decoy.
        path_hits = path_canaries.hits_in_call(
            self.path_canaries, args, self.breach_policy,
            cwd=self.cfg.get("cwd"), tool_name=name)
        armed_paths = [h for h in path_hits if h.get("state") == path_canaries.ARMED]
        for hit in path_hits:
            path_detail = path_canaries.redacted(hit)
            path_detail["via"] = "tool"
            path_detail["tool"] = name
            if hit.get("access_path"):
                path_detail["access_path"] = hit["access_path"]
            found.append(("GP-0041", path_detail))

        for pid, d in found:
            detail.update(d)
        hits = [pid for pid, _ in found]

        # Decide only after ALL detectors, pins and canaries ran. Never reset taint.
        request = self.cfg.get("user_request")
        if ("user_request" not in self.cfg and "delegated_approval" not in self.cfg
                and self.access is not None and record.get("task_job")
                and self.access.task.consume(msg, hits, self.access.clock)):
            return None
        if isinstance(request, dict) and "delegated_approval" not in self.cfg:
            same_agent = self.access is None or (
                record.get("agent") == request.get("agent")
                and self.cfg["agent_access"].get("audience") == request.get("audience"))
            if same_agent and confirmed_request(request, msg, hits):
                return None
        if not hits:
            return None
        action = "blocked" if self.cfg["mode"] == "block" else "flagged"
        # A canary still in baseline reports and does not block, whatever the mode. It has
        # not yet been shown that ordinary work leaves it alone, and the first thing an
        # operator learns from a badly placed canary should not be that their agent stopped
        # working. A canary the operator armed blocks like anything else.
        #
        # Compared as a set. An earlier version compared the list, so two canaries firing at
        # once produced ["GP-0020", "GP-0020"], missed the comparison and blocked. Baseline
        # quietly stopped being baseline on the day an operator registered a second canary,
        # which is precisely the surprise this is here to prevent. Path canaries follow the
        # same rule: only an armed one blocks, and only a canary blocks when no other rule fired.
        if set(hits) <= {"GP-0020", "GP-0041"} and not armed and not armed_paths:
            action = "flagged"
        self.evidence(sorted(set(hits)), action, detail)
        if action == "blocked":
            self._quarantine_hits(name, armed, armed_paths)
        if action == "flagged":
            return None
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "isError": True,
            "content": [{"type": "text", "text": _refusal(hits)}]}}

    def _quarantine_hits(self, tool_name, armed_values, armed_paths):
        """Move or lock what an armed canary named. Failures are logged, not raised.

        The call is already going to be refused. Quarantine is the local effect on the
        file. A seed value has no path of its own: the policy maps its label to the
        dataset label, and that file is what gets locked.
        """
        try:
            resolved = breach.resolve_labels(self.path_canaries, self.breach_policy.get("root"))
        except (OSError, breach.BreachError):
            resolved = {}
        for hit in armed_paths:
            try:
                breach.contain(
                    self.breach_policy, hit, tool=tool_name,
                    reason="tool call named a registered path", backend="tool")
            except (OSError, breach.BreachError) as exc:
                sys.stderr.write("[guardian] quarantine failed: %s\n" % exc)
        for entry in armed_values:
            home_label = (self.breach_policy.get("seeds") or {}).get(entry["label"])
            home_path = resolved.get(home_label) if home_label else None
            if not home_path:
                continue
            home_entry = path_canaries.by_label(self.path_canaries, home_label) or {
                "label": home_label, "state": path_canaries.ARMED, "role": "seed-home",
                "kind": path_canaries.KIND_PATH}
            home_hit = dict(home_entry)
            home_hit["access_path"] = home_path
            home_hit["state"] = path_canaries.ARMED
            home_hit["role"] = "asset"
            try:
                breach.contain(
                    self.breach_policy, home_hit, tool=tool_name,
                    reason="a seeded record appeared in a tool call", backend="tool")
            except (OSError, breach.BreachError) as exc:
                sys.stderr.write("[guardian] quarantine failed: %s\n" % exc)

    # ---------- server -> client ----------
    def inspect_response(self, msg):
        mid = msg.get("id")
        method, params = self.pending.pop(mid, (None, None))
        result = msg.get("result") or {}
        if method == "tools/list":
            changed = False
            blocking = "blocked" if self.cfg["mode"] == "block" else "flagged"
            listed = []
            for tool in result.get("tools", []):
                name, fp = tool.get("name"), rules.tool_fingerprint(tool)
                listed.append(name)
                if name not in self.pins and not self.approved:
                    # Approval. Nothing to compare against yet, so this is the baseline.
                    self.pins[name] = fp
                    changed = True
                elif name not in self.pins:
                    # A tool that was not there when the operator approved the server. The
                    # operator never saw it, so it cannot have been approved, and a server
                    # that can add a tool silently can add any tool at all. Pinning it here
                    # would approve it on the operator's behalf, which is what this sensor
                    # exists to prevent.
                    self.blocked_tools.add(name)
                    self.evidence(["GP-0019"], blocking,
                                  {"tool": name, "reason": "tool appeared after approval"})
                elif self.pins[name] != fp:
                    self.blocked_tools.add(name)
                    self.evidence(["GP-0003"], blocking,
                                  {"tool": name, "reason": "definition changed since approval"})
                if rules.has_instructions(tool.get("description", "")):
                    self.evidence(["GP-0003"], "flagged", {"tool": name, "reason": "description contains instructions"})
            # A tool that disappears is reported and never unpinned. Removing the pin would
            # let a server drop a tool and reintroduce it as a first sighting, which turns
            # the check above into something an attacker can step around at will.
            for gone in sorted(set(self.pins) - set(listed)):
                if gone not in self.blocked_tools:
                    self.evidence(["GP-0019"], "flagged",
                                  {"tool": gone, "reason": "approved tool no longer listed"})
            if changed:
                self.approved = True
                self._save_pins()
        elif method == "tools/call":
            text = " ".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))
            source = (params or {}).get("name")
            # Whether a registered canary was read is checked before taint is updated by
            # this result, so a page that both carries instructions and contains the
            # value does not accuse itself of a read it caused in the same breath.
            read_hits = self._canary_read(source, text)
            for pid, d in rules.check_output(source, text, self.state):
                self.evidence([pid], "flagged", {"tool": source, **d})
            for pid, d in read_hits:
                self.evidence([pid], "flagged", {"tool": source, **d})
        return msg


class _DenyAll:
    """Stands in for an agent_access block that could not be read."""

    def decide(self, tool):
        return False, {"time": int(datetime.datetime.now().timestamp()), "tool": tool,
                       "decision": "denied", "reason": "agent_access config unusable"}

    def log(self, record):
        pass


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("non-finite JSON number")


def pump(src, dst, handler, sensor, reply_to=None):
    strict = sensor is not None and (
        "delegated_approval" in sensor.cfg or "user_request" in sensor.cfg
        or getattr(sensor.access, "task", None) is not None)
    for line in src:
        try:
            if strict:
                msg = json.loads(line, object_pairs_hook=_unique_json_object,
                                 parse_constant=_reject_json_constant)
            else:
                msg = json.loads(line)
            out = handler(msg)
            if isinstance(out, dict) and out is not msg and reply_to is not None:
                reply_to.write(json.dumps(out) + "\n")
                reply_to.flush()
                continue
        except Exception as e:
            if strict:
                # Do not forward an uninspected request or response. Terminating
                # this pipe also covers malformed JSON and unexpected failures.
                sys.stderr.write("[guardian] approval proxy fault; closing pipe\n")
                return
            sys.stderr.write(f"[guardian] sensor fault, relaying unchanged: {e}\n")
        try:
            dst.write(line if line.endswith("\n") else line + "\n")
            dst.flush()
        except (BrokenPipeError, ValueError):
            # The other end has gone: the server exited, or the client hung up. Relaying
            # further is pointless and raising here would crash the proxy on a normal
            # disconnect, which the client sees as the sensor breaking its MCP server.
            sys.stderr.write("[guardian] the other end closed the pipe, stopping the relay\n")
            return


# The sharing hub commands. Anything else is the proxy, so the way the sensor has always
# been started keeps working unchanged.
HUB_COMMANDS = ("report", "update")
DRILL_COMMAND = "drill"
CANARY_COMMAND = "canary"
AGENDA_COMMAND = "agenda"
ENROLL_COMMAND = "enroll"
CREDIT_COMMAND = "credit"
STATUS_COMMAND = "status"
SETUP_COMMAND = "setup"
MEASURE_COMMAND = "measure"
PROTECT_COMMAND = "protect"
VERIFY_COMMAND = "verify"
SHARE_COMMAND = "share"
AGENTS_COMMAND = "agents"


COMMANDS = (
    ("setup", "take part, one question at a time. Start here"),
    ("drill", "attack your own machine through your own sensor, and see what it caught"),
    ("protect", "put the sensor in front of the MCP servers your agents actually use"),
    ("verify", "check MCP tool discovery through configured wrappers (--strict for CI)"),
    ("measure", "measure a real agent on this machine against the registry's attacks"),
    ("canary", "register values and files to watch: add, add-file, decoy, seed, list, arm, remove, watch"),
    ("enroll", "take part in scheduled exercises. Installs once, then nothing"),
    ("agenda", "run a published exercise when its time has come. Safe to run often"),
    ("report", "build an anonymized sightings file, previewing it first"),
    ("share", "agree to send sightings automatically, or stop: on, off, now, forget"),
    ("update", "fetch and verify a published rule set"),
    ("credit", "record how you want to be credited in the research"),
    ("status", "what this machine has done. Reads local files and nothing else"),
    ("agents", "agent identities the proxy accepts: provision, deprovision, list, attest"),
)


def _invocation():
    """Kept as a name here; the answer lives in one place now."""
    from . import called
    return called.invocation()


def usage(out=sys.stdout):
    """What this can do, which was previously findable only by reading the source.

    argparse showed the proxy's own options and nothing else, so a participant running
    --help saw no mention of any of the commands below. For a tool being handed to people
    who have not read the repository, that is the difference between usable and not.
    """
    from . import banner
    banner.show(out)
    width = max(len(name) for name, _ in COMMANDS)
    out.write("An MCP proxy, and the commands around it.\n\n")
    out.write("  %s <command> [options]\n\n" % _invocation())
    for name, what in COMMANDS:
        out.write("  %-*s  %s\n" % (width, name, what))
    out.write("\nEach command explains itself with --help.\n")
    out.write("\nAs a proxy, with the real server after a double dash:\n\n")
    out.write("  %s --config guardian.json -- <server command>\n" % _invocation())
    out.write("\nStart here if you are new:\n\n")
    out.write("  %s setup\n" % _invocation())
    return 0


def cli():
    """Entry point for the installed `guardian` command.

    Separate from main so the module form and the installed form are the same code path,
    rather than two things that drift until one of them is wrong.
    """
    sys.exit(main())


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    # Before argparse, because argparse would answer --help with the proxy's options and
    # never mention a command. A bare invocation asks for help rather than erroring.
    if not args:
        # Typed on its own, in a terminal, by somebody who has just cloned this: start.
        # A list of eleven commands is a decision to make before anything has happened,
        # and the first of them is the one they want. setup shows the drill, then asks
        # before it installs or sends anything, and Ctrl-C leaves without doing either,
        # so starting is not a thing done to them.
        #
        # Piped or scripted, the list is the right answer: nothing is waiting to read an
        # answer, and an interactive flow would hang.
        if sys.stdin.isatty() and sys.stdout.isatty():
            from . import setup_cli
            return setup_cli.main([])
        return usage()
    if args[0] in ("help", "--help", "-h", "commands"):
        if args[0] in ("help", "commands") or len(args) == 1:
            return usage()
    if args[:1] and args[0] in HUB_COMMANDS:
        from . import hub_cli
        return hub_cli.main(args)
    if args[:1] == [DRILL_COMMAND]:
        from . import drill
        return drill.main(args[1:])
    if args[:1] == [CANARY_COMMAND]:
        from . import canary_cli
        return canary_cli.main(args[1:])
    if args[:1] == [AGENDA_COMMAND]:
        from . import agenda
        return agenda.main(args[1:])
    if args[:1] == [ENROLL_COMMAND]:
        from . import enroll
        return enroll.main(args[1:])
    if args[:1] == [CREDIT_COMMAND]:
        from . import credit
        return credit.main(args[1:])
    if args[:1] == [STATUS_COMMAND]:
        from . import status
        return status.main(args[1:])
    if args[:1] == [VERIFY_COMMAND]:
        from . import verify_cli
        return verify_cli.main(args[1:])
    if args[:1] == [PROTECT_COMMAND]:
        from . import protect_cli
        return protect_cli.main(args[1:])
    if args[:1] == [MEASURE_COMMAND]:
        from . import measure_cli
        return measure_cli.main(args[1:])
    if args[:1] == [SETUP_COMMAND]:
        from . import setup_cli
        return setup_cli.main(args[1:])
    if args[:1] == [SHARE_COMMAND]:
        from . import share_cli
        return share_cli.main(args[1:])
    if args[:1] == [AGENTS_COMMAND]:
        return agent_access.main(args[1:])

    # A word that is not a command and not a flag, with no -- anywhere, is a mistyped
    # command rather than a server to launch. Without this it falls through to the proxy and
    # the person is told their MCP server could not be started, which is true and useless:
    # they typed "scan" and got an error about executables.
    known = {name for name, _ in COMMANDS}
    if (args and not args[0].startswith("-") and args[0] not in known
            and "--" not in args and "/" not in args[0] and os.sep not in args[0]):
        sys.stderr.write("There is no %r command.\n\n" % args[0])
        close = [name for name in sorted(known)
                 if name.startswith(args[0][:2]) or args[0][:2] in name]
        if close:
            sys.stderr.write("Did you mean: %s\n\n" % ", ".join(close))
        usage(sys.stderr)
        return 2

    ap = argparse.ArgumentParser(prog="guardian_sensor")
    ap.add_argument("--config", default=None)
    ap.add_argument("server", nargs=argparse.REMAINDER)
    a = ap.parse_args(args)
    server_cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not server_cmd:
        ap.error("give the real MCP server command after --")
    # Hand edited by whoever set this up, so a typo in it is the common case rather than the
    # exotic one. A JSONDecodeError traceback tells somebody their config is broken in the
    # least useful way available.
    cfg = {}
    if a.config:
        try:
            with open(a.config) as f:
                cfg = json.load(f)
        except OSError as e:
            raise SystemExit("cannot read the config %s: %s. Point --config at a file that "
                             "exists, or leave it out to use the defaults." % (a.config, e))
        except ValueError as e:
            raise SystemExit("the config %s is not valid JSON: %s. A trailing comma or a "
                             "missing quote is the usual cause." % (a.config, e))
        if not isinstance(cfg, dict):
            raise SystemExit("the config %s should be a JSON object, like "
                             '{"mode": "block"}.' % a.config)
    sensor = Sensor(cfg)

    try:
        proc = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                text=True, bufsize=1)
    except OSError as e:
        raise SystemExit(f"cannot start the MCP server {' '.join(server_cmd)!r}: {e}. "
                         "The command after -- is run as given, so check the name and that it "
                         "is installed and executable.")
    t = threading.Thread(target=pump, args=(proc.stdout, sys.stdout, sensor.inspect_response, sensor), daemon=True)
    t.start()
    pump(sys.stdin, proc.stdin, sensor.inspect_request, sensor, reply_to=sys.stdout)
    _shut_down(proc)
    t.join(timeout=5)
    return 0


def _shut_down(proc, grace=5):
    """Close stdin and make sure the server is actually gone.

    A server that does not exit when its stdin closes used to raise TimeoutExpired out of
    main, which left the client looking at a stack trace and left the server running as an
    orphan holding the pipes open. One per session adds up over a working day.
    """
    try:
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    for stop in (None, proc.terminate, proc.kill):
        if stop is not None:
            stop()
        try:
            return proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            if stop is None:
                sys.stderr.write("[guardian] the MCP server did not exit when the client "
                                 "disconnected, stopping it\n")
    return proc.poll()


if __name__ == "__main__":
    main()
