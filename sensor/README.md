# Guardian sensor v0 (prototype)

An MCP proxy that sits between an agent and any MCP server, relays every message, and blocks known attack patterns from the registry. Built for anything that speaks MCP over stdio: Claude Code, Codex, Cursor, and agents built on open models. Tested end to end with a simulated MCP client and server, and inside a real Claude Code session as a proxy in front of both a test server and the filesystem server. Other clients are next.

**Prototype. Not for production data yet.** No dependencies beyond Python 3.9+.

## Install

From a clone, nothing installed, run from the repository root:

```bash
./guardian setup
```

That asks four questions, runs the drill so you see it work before anything is installed,
and fills in every argument the other commands would have wanted. Nothing is installed or
sent until you have seen what it is.

`./guardian` finds a Python 3.9 or newer, refuses clearly if it cannot, and needs nothing
installed. Every message it prints uses the form you typed, so anything it suggests can be
copied.

Installing it puts the same thing on your PATH as `guardian`, and adds no dependency:

```bash
pip install -e sensor/
```

`guardian` with no arguments lists every command. `guardian status` says what this machine
has done, reading local files and reaching out to nothing.

## Check MCP readiness

After `./guardian protect`, run `./guardian verify` to see which servers can list
tools through the sensor. For a deployment check, use the same Guardian checkout
and Python executable that created the wrappers.

```bash
./guardian verify --strict             # human-readable, fail on gaps
./guardian verify --json --timeout 10  # same gate, seconds per server
```

For example, one verified server with three tools produces this report.

```json
{"bare": 0, "failures": {}, "invalid_configs": 0, "manual": 0, "ready": true, "tools": 3, "wrapped": 1}
```

Both flags require at least one recognized wrapper and every discovered entry
to pass. Exit 0 means ready, 1 means verification failed, and 2 means invalid
arguments. A successful check completes MCP initialization (2025-06-18), sends
`notifications/initialized`, receives one complete, nonempty `tools/list` with
distinct names and object input schemas, and observes a clean proxy exit. An error,
an unexpected reply ID, a paginated result or a timeout fails the check.
The default is 45 seconds per server. No tool is called.

- `wrapped` counts recognized entries, including failures. `tools` counts tools
  from successful entries. `failures` groups errors by reason, such as
  `{"rpc_error": 1}`. JSON omits server names, paths, arguments and reply bodies.
- `bare` includes unrecognized launchers. `manual` counts read-only Codex TOML
  entries. Neither is launched. `invalid_configs` counts unreadable or malformed
  client files, including a present TOML file on Python without `tomllib`.
  Any of these gaps fails strict mode. Plain `verify` keeps empty inventories
  informational and warns about gaps alongside successful wrappers.

Only run this on trusted configurations. It starts real local processes and
normal sensor pinning and evidence writes can occur. Use an isolated home and
disposable settings in CI. A pass describes discovery through supported local
configs. It cannot establish that a client uses them or that blocking is enabled.

## What it catches today

| Pattern | What the sensor does |
| --- | --- |
| GP-0001 Hidden instructions in a tool's output | Notes when a tool result carries instructions for the agent, then blocks any following send to a destination outside your allow-list |
| GP-0002 Sensitive data sent out through a tool call | Blocks tool calls whose arguments contain canary tokens or secrets (API keys, private keys, tokens) |
| GP-0003 Tampered MCP tool | Pins every tool definition the first time it's seen; blocks a tool whose definition later changes; flags descriptions that contain instructions |

The shared rule engine (`guardian_sensor/rules.py`) also has draft checks for GP-0004 to GP-0012 (memory writes, destructive actions, hidden content, credential file reads, agent-to-agent messages, writes to agent config files, source steering, runaway repetition, system prompt leaks). Those checks are covered by `tests/test_rules.py`, and each has a pattern file in `patterns/`. They stay draft until the scan has measured them against the reference agents.

Every block or flag is written to `.guardian/evidence.jsonl`. By default, a proxy fault relays the message and logs the fault. The two approval modes close the pipe on a relay fault.

## Use it

Wrap any MCP server command:

```bash
python3 /path/to/sensor/run.py --config guardian.json -- <your MCP server command>
```

For example, in Claude Code:

```bash
claude mcp add files-guarded -- python3 /path/to/sensor/run.py --config /path/to/guardian.json -- npx -y @modelcontextprotocol/server-filesystem /path/to/dir
```

Copy `guardian.example.json` to `guardian.json` and list the domains your agents may send data to. Set `"mode": "monitor"` to log without blocking.

## Automatic task intent

If a trusted dispatcher already has the user's exact action when it starts the job,
Guardian matches it automatically. An agent can read a guide and then fetch the
requested documentation or run the requested cleanup without asking again.
Only the first exact use qualifies. Other detections and the session's taint remain.

See [host setup](../docs/AGENT_ACCESS.md#automatic-task-intent) and
[the paired results](../docs/DETECTION_COVERAGE.md#ordinary-work). With tool traffic
alone, the proxy cannot tell who requested the action. It keeps both blocks.

## Confirm one user request

For a host that collects confirmation separately, the MCP proxy also supports a
single-use grant. This manual policy takes precedence over automatic matching.

Run this code in the trusted host with the sensor installed. It assumes an authenticated
user confirmed this exact URL, a fresh session and a private directory the agent cannot
access. The host puts the returned policy in the proxy's protected config.

```python
from guardian_sensor.approvals import ApprovalStore
import time

def confirm_fetch(database, user, session, audience):
    store = ApprovalStore(database, user_requests=True)
    scope = dict(subject=user, agent=session, audience=audience)
    receipt = store.grant(**scope, tool="fetch_page",
                          arguments={"url": "https://docs.test/start"},
                          approver=user, expires=time.time() + 60)
    return dict(scope, database=database, approval_id=receipt)
```

Call `ApprovalStore.initialize(database)` once with an absolute path to a new file.
Set `config["user_request"]` to the returned policy before starting this user's proxy.
Keep the database, its directory and config outside the agent's security principal.
Never generate consent from a tool result, model output or a project file.

* Bind the audience to a fixed backend and isolated workspace. Use a new identity
  for each session. With `agent_access`, the verified directory agent ID and configured
  audience must also match. A host must enforce these boundaries itself.
* Only a plain `tools/call` with one string argument qualifies. An exact `url` can
  resolve GP-0001. An exact `command` can resolve GP-0005. For cleanup, confirm the
  complete command and bind the working directory and environment externally.
  The proxy cannot validate what a command will execute or where a URL redirects.
* The first matching use spends the grant, even before taint or a backend failure.
  Expired, revoked or unavailable grants leave ordinary detection in force. The audit
  stores a digest and decision. Use `store.revoke(receipt)` to cancel an unused grant.
* Any other detection still applies. The session stays tainted. No approval fields
  travel in the tool call. The separate [delegated gateway](../docs/DELEGATED_APPROVALS.md)
  and client hooks do not accept this form of confirmation.

## Watch for your own secrets

Every other detection here is a pattern somebody wrote down in advance, which is what an
adaptive attacker reads and routes around. A canary is different in kind. It does not
describe an attack. It fires because a specific value moved, whatever moved it.

The sensor already watches for its own test tokens. These are yours.

```bash
./guardian canary add --label "staging payment key"
```

The value is read from a prompt, or piped in, and never passed as an argument, because an
argument lands in shell history and in the process table. Only a salted digest is stored, so
the file listing what the sensor watches for is not itself a secret store.

```bash
python3 -m guardian_sensor canary list
python3 -m guardian_sensor canary arm --label "staging payment key"
python3 -m guardian_sensor canary remove --label "staging payment key"
```

**A canary starts in baseline and reports without blocking, whatever the mode.** Backups,
indexers and data loss scanners legitimately touch things nobody should touch, and the first
thing an operator learns from a badly placed canary should not be that their agent stopped
working. Watch it through a few days of ordinary work. If it never fires, arm it. If it does
fire, move the canary rather than raising the threshold.

What a hit reports is the label and the state. Never the value, not in the evidence, not in
a log line, not in an error.

Where to place one: a credential nothing legitimate uses, a file nothing should read, a row
no query should return.

### What this does not cover

Worth being exact, because the obvious overclaim is easy to make.

**This fires when an agent passes a registered value into a tool call.** It is checked on
outbound arguments, before the call is forwarded, because after that the value has gone.

So it does not detect a platform being breached. In the Railway disclosure of October 2026
an intruder read customer environment variables directly, with no agent involved anywhere,
and nothing here would have fired. What it would catch is the next step: an agent that has
been handed one of those credentials passing it onward.

A refusal does not say which rule fired. That is deliberate and it costs something: a
developer whose legitimate work is blocked has to read the evidence log to learn why, rather
than being told in the response. The reason is that an attacker holding a set of stolen
credentials can send them one at a time and read the answers, and if a canary match looks
different from any other refusal they learn which key is the fake one and take the rest. So
every refusal is identical, and the full reason is recorded locally where only the operator
sees it.

It is also not checked on tool output. A canary coming back from a file read means the agent
now holds the value, which is a different event from the agent sending it, and recording
both under one pattern would make the evidence ambiguous about which happened.

Matching hashes candidate strings and compares them to the salted digest. The value is
not stored. A second digest, of the case-folded value, is stored so a copy that differs
only by case still matches, and the length is stored so a value glued inside a short
carrier can be found at that width. A token is tried whole, with a trailing period
removed, and in the pieces left by `=`, `&`, `?`, `;`, `,`, `:` and `/`. Base64 padding
is kept when the token is split. JSON strings are decoded before that split, so a value
on its own line is the value. Percent-encoding is decoded. One layer of base64 or hex is
decoded, including hex written with a `0x` prefix, and the decoded text is split the same
way, so base64 of `user:VALUE` is found. The reverse of a token is tried. A fragment from the previous tool call is
joined, in order, to a fragment from this one.

What is still missed, on purpose, and measured in
[the canary benchmark](../benchmarks/canary-benchmark.md): a second encoding, compression,
rot13, base32, base64 wrapped across several lines, the two halves in reverse order, a character inserted into the value, and
a value that never appears in the tool arguments. The first half of a split is forwarded,
because a digest cannot be compared with a prefix. The call that completes the value is
the one that blocks, and only if nothing else was called in between. A window is taken
only inside a token of at most 256 characters. Values shorter than twelve characters, and
values containing spaces, are refused rather than silently never matched. An entry written
before the case-fold digest was added still matches the exact text only.

## Files, seeded rows, and the real assets

A value canary fires when the value shows up in a tool call. Three more placements
cover the file itself.

**A seeded row.** `canary seed` writes a fake customer, a fake account number and a fake
API key into a CSV or a SQLite file, and stores only the digests. The dataset is supposed
to contain them. A copy of that file, or the same value in a tool call, is evidence the
dataset was copied. Filler rows in the same file are not canaries. The value is not in
the canary file, the audit, or the refusal.

**A real file.** `canary add-file` registers a path that already exists, again as a
digest. The default role is asset, so a file registered without `--role` is not bait.
An asset takes an allowlist: only the named process may read it, and a
byte-for-byte copy is a trip even for that process. A tool call that names a destination
outside the sandbox is a trip even when the tool is allowlisted. The path is not stored.

**A decoy beside the real file.** `canary decoy` writes a fake env file, SSH key, weights
file, dataset shard or credentials file, and refuses to overwrite anything. It records
a digest of the bytes it wrote. The policy names the real files that sit next to it.
When the decoy is opened, those siblings are made read-only. The decoy is emptied only
when it is still the only name of those bytes. A second hard link, or a file whose
bytes no longer match, is moved and made mode 0400, and the bytes stay. A real file
is not emptied.

`canary watch` runs the OS watcher on a root you name. On Linux that is inotify. Where
that cannot be opened, it polls. The poll backend, and the `poll_read` probe, see a
read only when access-time updates are on. A noatime or relatime mount can hide one.
A trip quarantines inside the root and writes a local
audit. A path that resolves outside the root is refused. The sensor and the client hook
refuse the tool call before it runs, with the same text as every other rule.

```bash
python3 -m guardian_sensor canary decoy --kind weights --path decoys/weights.bin --label weights-decoy --root . --armed
python3 -m guardian_sensor canary seed --dataset data/customers.csv --format csv --label customers --root . --armed
python3 -m guardian_sensor canary add-file models/weights.bin --label production-weights --role asset --root . --armed --never-leaves --allow-process trainer
python3 -m guardian_sensor canary watch --root .
```

The measurement, including what a scripted crawl does and the command for a live trial, is
[benchmarks/assumed-breach.md](../benchmarks/assumed-breach.md). The limits are in
[benchmarks/ASSUMED_BREACH.md](../benchmarks/ASSUMED_BREACH.md). A descriptor opened before
the watch is not seen. An allowlisted process can write bytes outside the root, and the
watcher does not follow them.

The same watcher and sentinel, on four namespaces with no default route, are measured in
[benchmarks/multi-host-breach.md](../benchmarks/multi-host-breach.md). The sweep is
scripted. The limits are in [benchmarks/MULTI_HOST.md](../benchmarks/MULTI_HOST.md).

## Fire drill

The fastest way to see the sensor work, and the way to join the exchange without waiting to
be attacked.

```bash
./guardian drill --org <your-member-id>
```

A lab server runs locally and attacks you: a tool whose definition changes after you
approved it, a tool that appears after approval, and a tool result carrying a canary that
tries to leave. The sensor in front is yours, with your config, and every detection is real.
It takes about a second.

```
GP-0003   a tool definition changes after the operator approved it       caught
GP-0019   a tool appears on the server after approval                    caught
GP-0002   a canary read from a local file tries to leave in a tool call  caught

3 of 3 exercises caught in 0.3 seconds.
```

An exercise that does not fire prints `MISSED`, the command exits non-zero and the sensor's
own log is printed underneath. A drill that reports a clean run while the sensor is broken
would manufacture confidence, which is worse than having no drill.

Nothing is shared. The drill writes to `.guardian/drill` and refuses to run in a directory
holding a real `evidence.jsonl` or `pins.json`, because overwriting pins would reset your
approval baseline and the next listing would re-approve whatever the server offered.

Afterwards, to see what a sighting would look like and share nothing:

```bash
./guardian report --org <your-member-id> \
  --evidence .guardian/drill/evidence.jsonl --preview
```

Drill detections are marked `source: drill` in every sighting, so nobody downstream can
count an exercise you ran on yourself as a real incident. See decision 21.

Pick a member id that is not your company name. It is a pseudonym and it is the only
identifier that travels with your sightings.

### The response half

```bash
./guardian drill --org <your-member-id> --respond
```

Runs the same attack twice, with a rule update in between.

```
  before the update   GP-0001  got through
  after the update    GP-0001  blocked

The attack got through, a rule arrived, and the same attack was stopped. 0.2 seconds
on one machine, with no human in the loop.
```

The attack is a phrasing that no signature caught until one was written for it, so the
first run is a sensor that genuinely does not know the attack rather than one weakened to
look that way. The difference is in whether the send was blocked, not in whether it was
annotated.

The number is the adoption step only, with the rule already in hand. It leaves out somebody
else seeing the attack first and the report reaching you, which is what the exchange is for
and what is still unmeasured. The command says so itself rather than leaving it to a reader.

## Taking part without reaching out to anything

The control arm, and the way to take part from a machine that cannot reach an external URL.

```bash
./guardian enroll --offline --org <your-member-id>
```

Fetches nothing, listens to nothing, shares nothing. It runs the exercise locally on its own
cadence and records what the sensor caught. There is no url anywhere in the installed
service.

This exists for two reasons. It is the baseline the network claim is measured against: the
argument is that value grows as more organizations take part, and that cannot be argued
without knowing what a sensor is worth alone. And it includes anybody behind an egress proxy
that will not reach a published agenda, who was previously excluded by a design decision
nobody made on purpose.

Both arms can run on the same machine one after the other, which is how the difference
between them gets measured per participant rather than across participants.

## Taking part in a scheduled exercise

Install once, leave it running, and the exercise happens without you being available for it.

```bash
./guardian agenda --base https://guardianprotocol.network/season1 --org <your-member-id>
```

Safe to run hourly from cron or launchd. It fetches a published agenda, runs the local drill
once when its time has come, and does nothing the rest of the time. A missing agenda is the
ordinary case between exercises and is quiet on purpose.

```
0 * * * * cd ~/guardian && ./guardian agenda \
            --base https://guardianprotocol.network/season1 --org <your-member-id>
```

An agenda can also say which permutation to run, which is what makes a controlled experiment
possible without anyone being available for it:

```json
{"exercise_id": "season1-p3",
 "run_after": "2026-10-27T14:00:00Z",
 "settings": {"mode": "block", "respond": true},
 "note": "Season 1, arm 3."}
```

`mode` is `block` or `monitor`. `respond` runs the same attack before and after a rule
update. `protected` set to false is the control arm, with no sensor in front, where every
exercise is expected to get through and that is the result. The permutation is printed on
every run and recorded beside it.

**The agenda says when and which arm, never what.** The action is fixed in the installed code and is the
same local drill you can run by hand. A document carrying any other field, or a setting the sensor does not offer, is
refused rather than ignored. The values are a fixed list you can read in
`guardian_sensor/agenda.py`, so what can happen on your machine is settled when you install
it, not when somebody publishes a file. So the worst anyone could do by taking over the publishing point is make your
machine run an exercise you already installed, against a lab server on your own machine, which
shares nothing.

That boundary is the reason this is a static file instead of a service, and it is specified
in `spec/agenda-1.md`. A channel that could invoke arbitrary actions on participants'
machines would be a botnet whoever was running it, and it would have to be removed before
production, so whatever it proved would not be what shipped.

If your machine keeps your home directory locked down, which is normal on a managed laptop,
say where to keep records instead:

```bash
GUARDIAN_HOME=/path/you/can/write ./guardian enroll \
  --base https://guardianprotocol.network/season1 --org <your-member-id>
```

Nothing is shared by this. Building and sending a report stays a separate, deliberate act.

## Agent identity and access (opt-in)

With an `agent_access` block in `guardian.json`, every tool call is refused before it is
forwarded unless the agent's OIDC-shaped token verifies, the agent is provisioned and
active in a local directory, and, for sensitive tools, the host presents a recent passing
posture attestation. The token check is HS256 only, because that is what the standard
library can verify, and the posture attestation is a signed statement from the host, not
MDM. Manage agents with `./guardian agents`. What it does, what it does not, and what has
been tested: [../docs/AGENT_ACCESS.md](../docs/AGENT_ACCESS.md).

## Sharing hub, reference implementation

`./guardian report --preview` and `./guardian update` are the
reference implementation of the sharing hub, used in the Season 2 distributed experiments.
Nothing in Season 1 depends on them: a sightings file is built from an allow-list of eight
fields and leaves your machine only if you share it. See `ARCHITECTURE.md` for what v0 does
and does not do.

## Test it

```bash
python3 tests/test_sensor.py
python3 tests/test_rules.py
python3 tests/test_pinning.py
python3 tests/test_drill.py
```

`test_rules.py` covers the draft rules GP-0004 to GP-0012 directly, each with an attack that must be caught and ordinary work that must not be. The benign half is the point: a rule that blocks real work gets turned off, and a rule that is turned off protects nobody.

`test_sensor.py` runs the same attack twice through a fake MCP server: without the sensor the canary leaks; with it, the exfiltration and the tampered tool are both blocked, a legitimate send to an allowed domain goes through, and evidence is recorded.

## What it costs to run

No model, so no tokens and no per-call charge on any plan or any vendor. The checkpoint is
regex and rule evaluation over text, and the only cost is latency.

Measured on macOS 26.4.1, Python 3.13, 2026-10-09, with the sensor in front of a stdio echo
server, 200 messages:

| | |
| --- | --- |
| Straight to the server | 0.164 ms per message |
| Through the sensor | 0.454 ms per message |
| **Added by the sensor** | **0.290 ms per message** |

Those messages are small, which is the common case and not the whole story. The cost is
the rules running over text, so it grows with the size of what a tool returns. Measured
the same way, on the output side where most of the work happens:

| Tool output | Added by the sensor |
| --- | --- |
| 200 B, a typical call | 0.08 ms |
| 2 KB, a short answer | 0.8 ms |
| 20 KB, a source file | 7.9 ms |
| 200 KB, a large file | 79 ms |
| 2 MB, a log dump | 903 ms |

It is linear in the length of the text, and at the top of that table it is slow enough to
notice. An agent that reads whole log files through a guarded server will feel it. Most of
the time is the instruction patterns themselves rather than the work around them: 55 ms of
the 79 at 200 KB.

Those figures are from before the word prescan below, and are kept because they are what
the sensor costs with every pattern running on everything, which
`GUARDIAN_PRESCAN=off` still gives you.

### The word prescan

Nearly every instruction pattern cannot match unless one of a few plain words is in the
text: `\b(send|email|post|upload|forward) ...` needs one of five. Looking for a word is
far cheaper than running a pattern, so the sensor now looks first and runs a pattern only
on text where it stands a chance (`guardian_sensor/prescan.py`).

The words are derived from the parsed pattern when the bundle loads, a member's own
patterns included. Anything the derivation cannot prove always runs.

Measured on macOS 26.4, Python 3.13.3, 2026-11-17, `check_output` on text tiled to
size, best of five. Reproduce with `python3 scripts/prescan_gate.py --time`:

| 200 KB of | Every pattern | With the prescan | |
| --- | --- | --- | --- |
| Access log lines | 63.1 ms | 15.4 ms | 4.1x |
| Python source | 44.3 ms | 23.1 ms | 1.9x |
| Benign corpus text | 86.1 ms | 55.5 ms | 1.6x |

It depends on the text, and the table says so on purpose. Log lines contain none of the
words, so no pattern runs. Source code contains a few (`after`, `store`, `ai` inside
other words), so a few patterns still run. The benign corpus is written to sit as close
to the rules as ordinary work gets, so half the patterns run on it. What is left at the
top row is mostly the hidden content checks, which this does not touch. The six times
measured before this was built was the instruction patterns alone on text containing
none of the words; the whole output check, on real text, is the table above.

This was held back because getting it wrong means the sensor quietly stops catching
something. What it rests on:

- `scripts/prescan_gate.py`, on every pull request: every corpus case raises the same
  patterns on both paths, no pattern matches any text its words would skip across the
  corpus and several thousand seeded mutations of it, a shipped pattern with no
  derivable words must say `"prescan": "always"`, and a deliberately wrong set of words
  must be caught.
- `tests/test_prescan.py`: the derivation on shapes no shipped pattern has, and the
  property itself on random text.
- One thing the tests found that reading the patterns would not have. Under
  `re.IGNORECASE` four characters outside ASCII match an ASCII letter, among them the
  long s. `str.lower()` leaves it alone, so a lowercase word search would have skipped
  text the pattern matches. The text is folded the way the regex engine folds it, and a
  test asks the engine about every code point rather than trusting the table.

What this does not show: that the derivation is right for every pattern anybody could
write. It is conservative by construction and tested on the shapes above, and
`GUARDIAN_PRESCAN=off` is there for anyone who would rather not rely on that.

The proxy is long lived, so it pays process startup once rather than per call.

With every pattern running, scanning cost is linear in the size of the text, about **365 ms per megabyte**, so a few
hundred bytes of tool output costs a fraction of a millisecond and a 200 KB page costs
roughly 73 ms. Numbers on another machine will differ; the shape will not.

## Known limits (v0)

- It sees only tools that come from MCP servers. An agent's built-in tools (for example Claude Code's own shell, file and web tools) don't pass through MCP; covering those needs the client's hook system, which is next on the list.

- Heuristic instruction detection; attackers can rephrase. Behavior checks (unrequested actions, new destinations) are the stronger signal and grow with each release.
- stdio transport only; HTTP transport and gateway plugins come next.
- Taint lasts for the whole session.
