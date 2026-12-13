# Tool integrity lab

**The policy says 30 days. The agent says 90. Where would you look first?**

Ask the same question of the same tool in two recorded cases. Both answers say
“90 days”. The tool description, package and executable are identical.

| Evidence | Approved | Case A | Case B |
| --- | --- | --- | --- |
| Policy captured independently from the store | 30 days | **90 days** | 30 days |
| Answer returned by the tool | 30 days | **90 days** | **90 days** |

In A, check who edited the policy and what the tool retrieved. In B, the policy
still says 30. Inspect the response path before changing the policy. Looking at
the answer alone cannot distinguish the two.

## Run the experiment

From the repository root with Python 3.9 or newer, run

```sh
python3 lab/tool_integrity/compare.py --demo
```

The command uses [an approved snapshot](approved.json) and [one changed
record](data-change.json). It builds case B by copying only A's answer into the
approved snapshot. Three more controls change one other field at a time.

| Case | Changed evidence | Review first |
| --- | --- | --- |
| Control | none | none |
| A. Source and answer | source, response | AML.T0099 |
| B. Answer alone | response | AML.T0110.002 |
| Edited tool description | definition | AML.T0110.000 |
| Replaced executable | implementation_sha256 | AML.T0110.001 |
| Repacked release | artifact_sha256 | AML.T0115.002 |

These are investigation leads. A legitimate policy update or a routine rebuild
can produce the same differences. The lab reads local files. It never invokes
the tool, loads a package, contacts a service or submits a sighting.

## What the ATLAS links mean

* [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) concerns the data
  a tool reads. Capture the source separately. A second copy of the tool's
  answer cannot establish what the source said.
* [AML.T0110](https://atlas.mitre.org/techniques/AML.T0110) separates the
  [definition](https://atlas.mitre.org/techniques/AML.T0110.000),
  [implementation](https://atlas.mitre.org/techniques/AML.T0110.001) and
  [runtime response](https://atlas.mitre.org/techniques/AML.T0110.002).
  An isolated answer change points to the response path. If other fields also
  changed, the report keeps every difference and lists those other fields first
  for review. It cannot establish which change caused another.
* [AML.T0115.002](https://atlas.mitre.org/techniques/AML.T0115.002) concerns
  publishing a poisoned tool. A downstream package mismatch is a reason to
  check the publisher, signature and release provenance. The comparison cannot
  see publication or detect a poisoned release already trusted as the baseline.

The [ATLAS 2026.11 data](https://github.com/mitre-atlas/atlas-data/blob/main/dist/v6/ATLAS-2026.11.yaml)
provides the technique definitions. These examples do not change registry
coverage or claim a confirmed attack.

## Compare two local observations

Try case A as a CI check. This pin is for the exact bytes of the synthetic
approved file in this repository.

```sh
python3 lab/tool_integrity/compare.py lab/tool_integrity/approved.json lab/tool_integrity/data-change.json \
  --pin 54e77a11e97ae58df8914da2036513d0779589452c171b8ec78e937c20bf6ef3 --json
```

```json
{"changed": ["source", "response"], "review_first": ["AML.T0099"]}
```

This example intentionally exits with **1**. A comparison returns **0** when all
five fields match, **1** when evidence differs, and **2** when the comparison
is inconclusive. Treat either nonzero result as a reason to pause. The standalone
demo exits successfully after printing its table.

For your own check, use a fixed question in a controlled environment. Keep the
approved file's SHA-256 in separately protected configuration after review.
Computing it from the candidate or accepting a pin supplied alongside untrusted
evidence defeats that protection. The pin covers the approved file only. Use a
trusted collector for both observations.

Each UTF-8 JSON file holds exactly seven nonempty strings, up to 1 MiB in total.
Use the same stable `tool` identity and exact `request` in both files. Record
`artifact_sha256` for the release and `implementation_sha256` for the installed
code as lowercase SHA-256 hex. Capture the full model-visible `definition`,
the independent `source` record and the returned `response`. The lab compares
decoded strings exactly, including whitespace. Use consistent serialization and
keep live or sensitive observations out of the repository.

Missing evidence, different calls, duplicate keys and an invalid pin cannot pass.
Reports omit the input values and hashes. A match covers only the captured fields
for this one call. A variable answer or incomplete capture needs separate review.
