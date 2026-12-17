"""Check MCP tool discovery through configured Guardian wrappers. Python 3.9+.

Start trusted local commands just as a client would. Only initialize and list tools.
A listing checks connectivity, not whether a particular tool call would be allowed.
"""

import argparse
from collections import Counter
import json
import os
import signal
import subprocess
import sys
import threading
import time

from . import called, clients, paint, sensor

TIMEOUT = 45
PROTOCOL = "2025-06-18"
# Never print server messages, process errors, arguments or environment values.
REASONS = {
    "start_failed": "could not start the configured command",
    "timeout": "timed out",
    "rpc_error": "the server returned a JSON-RPC error",
    "invalid_reply": "missing, malformed or mismatched JSON-RPC response",
    "invalid_initialize": "the server did not confirm MCP tool discovery",
    "invalid_tools": "the tool list is malformed",
    "empty_list": "the server returned no tools",
    "incomplete_list": "the server returned a partial tool list",
    "exit_error": "the process exited with an error",
}


class _Failure(Exception):
    """Only fixed reason codes cross the boundary into the report."""


def _exchange(process):
    def send(message):
        message["jsonrpc"] = "2.0"
        process.stdin.write(json.dumps(message).encode() + b"\n")
        process.stdin.flush()

    def request(number, method, params):
        send({"id": number, "method": method, "params": params})
        # Logging notifications can precede either response. Never count them
        # as an answer or allow an unlimited stream to consume memory.
        for _ in range(128):
            line = process.stdout.readline(4 * 1024 * 1024)
            if not line.endswith(b"\n"):
                raise _Failure("invalid_reply")
            msg = json.loads(line.decode("utf-8"), object_pairs_hook=sensor._unique_json_object,
                             parse_constant=sensor._reject_json_constant)
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                raise _Failure("invalid_reply")
            if "id" not in msg and isinstance(msg.get("method"), str):
                continue
            if type(msg.get("id")) is not int or msg["id"] != number or "method" in msg:
                raise _Failure("invalid_reply")
            if "error" in msg:
                raise _Failure("rpc_error")
            if not isinstance(msg.get("result"), dict):
                raise _Failure("invalid_reply")
            return msg["result"]
        raise _Failure("invalid_reply")

    init = request(1, "initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                     "clientInfo": {"name": "guardian-verify", "version": "1"}})
    caps = init.get("capabilities")
    info = init.get("serverInfo")
    if (init.get("protocolVersion") != PROTOCOL or not isinstance(caps, dict)
            or not isinstance(caps.get("tools"), dict) or init.get("isError")
            or not isinstance(info, dict)
            or not all(isinstance(info.get(k), str) and info[k] for k in ("name", "version"))):
        raise _Failure("invalid_initialize")
    send({"method": "notifications/initialized"})
    result = request(2, "tools/list", {})
    tools = result.get("tools")
    if not isinstance(tools, list) or result.get("isError"):
        raise _Failure("invalid_tools")
    names = set()
    for tool in tools:
        if (not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
                or not tool["name"].strip() or tool["name"] in names
                or not isinstance(tool.get("inputSchema"), dict)
                or tool["inputSchema"].get("type") != "object"):
            raise _Failure("invalid_tools")
        names.add(tool["name"])
    # The sensor pins one complete listing. Never present one page as the full set.
    if result.get("nextCursor") is not None:
        raise _Failure("incomplete_list")
    if not tools:
        raise _Failure("empty_list")
    return len(tools)


def ask(entry, timeout=TIMEOUT):
    """Return (ok, reason code, tool count) under one deadline for both replies."""
    args = entry.get("args", [])
    env = entry.get("env", {})
    if (not isinstance(args, list) or not all(isinstance(a, str) for a in args)
            or not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values())):
        return False, "start_failed", 0
    try:
        process = subprocess.Popen(
            [entry.get("command")] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={**os.environ, **env}, cwd=entry.get("cwd") or None,
            start_new_session=os.name == "posix")
    except (OSError, TypeError, ValueError):
        return False, "start_failed", 0

    # A blocking readline cannot enforce a deadline. One worker owns both pipes,
    # including close, so a partial line cannot block the caller during cleanup.
    result = (False, "invalid_reply", 0)

    def exchange():
        nonlocal result
        try:
            with process.stdin, process.stdout:
                count = _exchange(process)
            result = (True, "", count)
        except _Failure as exc:
            result = (False, exc.args[0], 0)
        except (OSError, ValueError, RecursionError):
            pass

    worker = threading.Thread(target=exchange, daemon=True)
    deadline = time.monotonic() + timeout
    try:
        worker.start()
        worker.join(timeout)
        if worker.is_alive():
            return False, "timeout", 0
        if not result[0]:
            return result
        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            return False, "exit_error", 0
        return result
    except subprocess.TimeoutExpired:
        return False, "timeout", 0
    finally:
        if process.returncode is None:
            # The proxy starts the server. Stop both, never the caller's group.
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                else:
                    process.kill()
            except (PermissionError, ProcessLookupError):
                # macOS can report EPERM for a group whose last member just exited.
                if process.poll() is None:
                    process.kill()
            process.wait()
            worker.join(timeout=0.2)


def _wrapped(entry):
    # Recognize the launcher written by protect in this installation. A path
    # somewhere in the arguments of an unrelated command is not a wrapper.
    args = entry.get("args")
    return (entry.get("command") == sys.executable and isinstance(args, list)
            and len(args) >= 5 and args[0] == clients.RUN_PY and args[1] == "--config"
            and isinstance(args[2], str) and args[3] == clients.SEPARATOR
            and isinstance(args[4], str) and bool(args[4]))


def main(argv=None, out=sys.stdout):
    ap = argparse.ArgumentParser(
        prog="%s verify" % called.invocation(),
        description="Check MCP tool discovery. Starts configured wrappers on this machine.")
    ap.add_argument("--timeout", type=int, default=TIMEOUT, help="seconds per server (default 45)")
    ap.add_argument("--strict", action="store_true",
                    help="require a nonempty inventory with every server verified")
    ap.add_argument("--json", action="store_true",
                    help="print only counts and fixed reasons for CI (implies --strict)")
    a = ap.parse_args(argv)
    if not 0 < a.timeout <= threading.TIMEOUT_MAX:
        ap.error("--timeout must be positive and within the system timer range")

    invalid = set()
    found = clients.discover(invalid)
    manual = clients.discover_read_only(invalid)
    wrapped = [f for f in found if _wrapped(f[4])]
    bare = [f for f in found if not _wrapped(f[4])]
    failures = Counter()
    total = 0
    for client, path, where, name, entry in wrapped:
        if not a.json:
            label = name if where == client["name"] else "%s (%s)" % (name, where)
            out.write("  %-28s " % label[:28])
            out.flush()
        ok, reason, tools = ask(entry, timeout=a.timeout)
        if not ok:
            failures[reason] += 1
        total += tools
        if not a.json:
            if ok:
                out.write("%s, %d tool%s through the sensor\n"
                          % (paint.paint("answers", "good", out), tools,
                             "" if tools == 1 else "s"))
            else:
                out.write("%s: %s\n" % (paint.paint("failed", "bad", out), REASONS[reason]))

    ready = bool(wrapped) and not (failures or bare or manual or invalid)
    if a.json:
        print(json.dumps({"ready": ready, "wrapped": len(wrapped), "tools": total,
                          "bare": len(bare), "manual": len(manual),
                          "invalid_configs": len(invalid), "failures": failures},
                         sort_keys=True), file=out)
        return int(not ready)

    if not found:
        out.write("No MCP servers found in supported JSON configs.\n")
    elif not wrapped:
        out.write("Nothing is being inspected through a recognized wrapper.\n")
    if failures:
        out.write("%d of %d wrapped servers failed verification.\n"
                  % (sum(failures.values()), len(wrapped)))
        out.write("If your agent quietly lost a tool, check the command and config. "
                  "To undo wrapping: %s protect --remove\n" % called.invocation())
    if bare:
        out.write("%d unverified server(s): %s. Review with %s protect --print-only.\n"
                  % (len(bare), ", ".join(f[3] for f in bare[:6]), called.invocation()))
    if manual:
        out.write("%d server(s) in read-only configs need manual review: %s\n"
                  % (len(manual), ", ".join(n for _, _, n, _ in manual[:6])))
    if invalid:
        out.write("%d client config(s) could not be fully read.\n" % len(invalid))
    if ready:
        out.write("All %d wrapped server(s) returned tool lists.\n" % len(wrapped))
    if a.strict:
        return int(not ready)
    return int(bool(failures) or (bool(found) and not wrapped))
