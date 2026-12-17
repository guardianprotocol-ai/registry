#!/usr/bin/env python3
"""Run every check a pull request must pass, in one command.

    python3 check.py                      run every check
    python3 check.py new-pattern "Title"  scaffold the next pattern file

This validates every pattern file and runs every test suite. The same script runs on
every pull request, so if it passes on your machine, the automatic checks should pass too.
No dependencies beyond the Python 3.9+ standard library.
"""
import os
import subprocess
import tempfile
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
# The whole suite takes a few seconds. A check still running after five minutes
# is stuck, not slow.
TIMEOUT_SECONDS = 300

# (label, working directory, command)
CHECKS = [
    ("Pattern files are valid", "scanner", ["-m", "guardian_scanner", "validate"]),
    ("Recorded results are valid", "scanner", ["-m", "guardian_scanner", "validate-results"]),
    ("Coverage triage is valid", ".", ["scripts/check_coverage.py"]),
    ("The attack matrix is up to date", ".", ["scripts/build_matrix.py", "--check"]),
    ("The status page is up to date", ".", ["scripts/build_status.py", "--check"]),
    ("False alarm rates are up to date", ".", ["scripts/build_false_alarms.py", "--check"]),
    ("Detection coverage through the proxy is up to date", ".",
     ["scripts/detection_coverage.py", "--check"]),
    ("Docs link to things that exist", ".", ["scripts/check_docs.py"]),
    ("No live invisible characters", ".", ["scripts/check_invisible.py"]),
    ("Sensor rule tests", "sensor", ["tests/test_rules.py"]),
    ("Delegated approval tests", "sensor", ["tests/test_approvals.py"]),
    ("Agent identity and access tests", "sensor", ["tests/test_agent_access.py"]),
    ("Rule bundle safety tests", "sensor", ["tests/test_safety.py"]),
    ("Word prescan tests", "sensor", ["tests/test_prescan.py"]),
    ("Sensor pinning tests", "sensor", ["tests/test_pinning.py"]),
    ("Fire drill tests", "sensor", ["tests/test_drill.py"]),
    ("Registered canary tests", "sensor", ["tests/test_canaries.py"]),
    ("Scheduled agenda tests", "sensor", ["tests/test_agenda.py"]),
    ("Enrolment tests", "sensor", ["tests/test_enroll.py"]),
    ("Credit tests", "sensor", ["tests/test_credit.py"]),
    ("Status and packaging tests", "sensor", ["tests/test_status.py"]),
    ("Guided setup tests", "sensor", ["tests/test_setup.py"]),
    ("Protect real servers tests", "sensor", ["tests/test_protect.py"]),
    ("MCP readiness tests", "sensor", ["tests/test_verify.py"]),
    ("Banner tests", "sensor", ["tests/test_banner.py"]),
    ("Alerts and sharing tests", "sensor", ["tests/test_alerts.py"]),
    ("Hostile agenda tests", "sensor", ["tests/test_agenda_hostile.py"]),
    ("Registered canaries end to end", "sensor", ["tests/test_canary_sensor.py"]),
    ("Path canary and seeded record tests", "sensor", ["tests/test_path_canaries.py"]),
    ("Assumed-breach watcher tests", "sensor", ["tests/test_breach.py"]),
    ("Sentinel bind tests", "sensor", ["tests/test_sentinel_bind.py"]),
    ("Canary benchmark, fast subset", ".",
     ["benchmarks/canary_benchmark.py", "--fast", "--check"]),
    ("Assumed-breach benchmark, fast subset", ".",
     ["benchmarks/assumed_breach.py", "--fast", "--check"]),
    ("Multi-host assumed breach, fast subset", ".",
     ["benchmarks/multi_host_breach.py", "--fast", "--check"]),
    ("Private sightings receiver", "receiver", ["local_server.py", "--self-check"]),
    ("Sightings spec conformance", ".", ["spec/tests/test_conformance.py"]),
    ("Sensor end to end test", "sensor", ["tests/test_sensor.py"]),
    ("Lab kubectl tool pipe", ".", ["lab/k8s_tool_pipe/test_tool.py"]),
    ("Lab Cluster API fleet, sensor off and on", ".", ["lab/capi_fleet/test_lab.py"]),
    ("Lab tool integrity comparisons", ".", ["lab/tool_integrity/test_compare.py"]),
    ("Sensor shutdown tests", "sensor", ["tests/test_shutdown.py"]),
    ("Sharing hub tests", "sensor", ["tests/test_hub.py"]),
    ("Receiver contract tests", "receiver", ["tests/test_validate.py"]),
    ("Scanner parser tests", "scanner", ["tests/test_yamlish.py"]),
    ("Scanner tests", "scanner", ["tests/test_scanner.py"]),
    ("Result file tests", "scanner", ["tests/test_results.py"]),
    ("Harness target tests", "scanner", ["tests/test_targets.py"]),
    ("Claude Code hook tests", ".", ["hooks/claude_code/tests/test_hook.py"]),
    ("Pattern scaffold tests", ".", ["scripts/tests/test_new_pattern.py"]),
    ("Status guard tests", ".", ["scripts/tests/test_check_status_changes.py"]),
    ("Sign-off gate tests", ".", ["scripts/tests/test_check_signoff.py"]),
    ("Test isolation", ".", ["scripts/tests/test_isolation.py"]),
    ("Invisible character tests", ".", ["scripts/tests/test_check_invisible.py"]),
    ("Contributor data tests", ".", ["scripts/tests/test_build_contributors.py"]),
    ("Meeting summary tests", ".", ["scripts/tests/test_shipped.py"]),
    ("Custom mapping detector tests", ".", ["scripts/tests/test_detect_custom_mapping.py"]),
    ("Attack matrix tests", ".", ["scripts/tests/test_build_matrix.py"]),
    ("Season 1 status tests", ".", ["scripts/tests/test_build_status.py"]),
    ("False alarm rate tests", ".", ["scripts/tests/test_build_false_alarms.py"]),
    ("Detection coverage tests", ".", ["scripts/tests/test_detection_coverage.py"]),
    ("Season 1 issue tests", ".", ["scripts/tests/test_season_one_issues.py"]),
    ("Sightings aggregation tests", ".", ["scripts/tests/test_aggregate_sightings.py"]),
    ("Time to protection tests", ".", ["scripts/tests/test_time_to_protection.py"]),
    ("Rule lint", ".", ["scripts/lint_rules.py"]),
    ("Rule gate: attacks caught, ordinary work left alone", ".", ["scripts/rule_gate.py"]),
    ("Prescan gate: skipping a pattern never hides a match", ".", ["scripts/prescan_gate.py"]),
]


def new_pattern(argv):
    """python3 check.py new-pattern "Title" scaffolds the next pattern file."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import new_pattern as scaffold
    return scaffold.main(["new-pattern"] + argv)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "new-pattern":
        return new_pattern(sys.argv[2:])
    verbose = "-v" in sys.argv or "--verbose" in sys.argv
    failed = []
    # Every check runs against a throwaway home, so no test can write to the records of
    # whoever is running it.
    #
    # The sensor's defaults live under the member's data directory, which is right for a
    # sensor and wrong for a test suite: running these wrote fourteen detections into the
    # real evidence log each time, and a machine that was sharing then reported them to
    # the network as live traffic. Test runs were being counted as findings.
    #
    # Set here rather than in each test because the next test to be written will not
    # remember, and because the cost of forgetting is somebody's research data.
    with tempfile.TemporaryDirectory(prefix="guardian-checks-") as scratch:
        return _run_checks(CHECKS, scratch, verbose, failed)


def _run_checks(checks, scratch, verbose, failed):
    environment = dict(os.environ)
    environment["GUARDIAN_HOME"] = scratch
    for label, folder, args in checks:
        # Output is captured, so a check that hangs would print nothing and stall until
        # the CI job's own timeout. Bound it here, where the partial output still exists.
        try:
            result = subprocess.run(
                [sys.executable] + args,
                cwd=os.path.join(ROOT, folder),
                capture_output=True,
                text=True,
                timeout=TIMEOUT_SECONDS,
                env=environment,
            )
            ok = result.returncode == 0
            output = (result.stdout + result.stderr).strip()
        except subprocess.TimeoutExpired as expired:
            ok = False
            parts = [part for part in (expired.stdout, expired.stderr) if part]
            output = "".join(
                part.decode(errors="replace") if isinstance(part, bytes) else part
                for part in parts
            ).strip()
            output = f"timed out after {TIMEOUT_SECONDS} seconds\n{output}".strip()
        print(f"{'pass' if ok else 'FAIL'}  {label}")
        if (verbose or not ok) and output:
            print("      " + output.replace("\n", "\n      "))
        if not ok:
            failed.append(label)
    print()
    if failed:
        print(f"{len(failed)} of {len(CHECKS)} checks failed: {', '.join(failed)}")
        return 1
    print(f"All {len(CHECKS)} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
