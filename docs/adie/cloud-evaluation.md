# OpenRouter reasoning evaluation

ADIE used `nvidia/nemotron-3.5-lightning:free` at `https://openrouter.ai/api/v1`. The public model catalog listed the exact identifier. OpenRouter documents tool calling for this model and does not advertise JSON-schema response formatting. Its free endpoint warns against submitting personal or confidential information. [OpenRouter model and provider terms](https://openrouter.ai/nvidia/nemotron-3.5-lightning%3Afree)

## Method and results

Two runs each submitted the same six fictional cases for one minimum-password-length control. They covered a value below, at and above the threshold, plus missing, partial and stale observations. The deterministic baseline specified the result and the two evidence IDs in advance. ADIE checked the returned model identifier, function name, JSON contract, status and exact evidence IDs before accepting a response. The second run used the same prompt and cases.

| Metric | Run 1 | Run 2 | Combined |
| --- | ---: | ---: | ---: |
| HTTP 200 and schema-valid conclusion | 6/6 | 6/6 | 12/12 |
| Correct status against deterministic rules | 4/6 | 4/6 | 8/12 |
| Exact evidence attribution | 6/6 | 6/6 | 12/12 |
| Unsupported conclusions among schema-valid responses | 2/6 | 2/6 | 4/12 |
| Accepted after deterministic validation | 4/6 | 4/6 | 8/12 |
| Median end-to-end latency | 3.232 s | 4.976 s | 4.032 s |
| Maximum end-to-end latency | 4.847 s | 6.747 s | 6.747 s |

The model assigned definite outcomes to partial and stale evidence in both runs. The validator rejected each of those four conclusions. These results characterize this six-case fictional suite across two runs. Accuracy for live directory questions, broader controls, prose generation and prolonged free-tier availability remains unmeasured. The two separate browser checks each passed their fictional case and took 5.00 and 25.25 seconds. Those smoke checks are outside the two-run metrics.

## Reproduce

Run from the project root with the key in the existing owner-only `.env` file or the service process environment.

~~~bash
.venv/bin/python -m tools.cloud_evaluation --repetitions 2 \
  --output .adie/cloud-evaluation.json
~~~

The Evidence assistant offers the same fixed cases through the authenticated API. Only the case selector crosses from the browser to the service. The outbound request is built from constants and includes fictional values, generic evidence IDs and the pinned model configuration. Directory evidence, user questions, uploaded documents and credentials other than the OpenRouter bearer token stay local. The project records the result and latency and limits the endpoint to 12 attempts per hour. Rejected model content is discarded. The recovered workspace runs with its legacy document model configuration removed.

The live password-length assessment uses the selected snapshot's recorded authentication observation. It calculates the threshold decision inside ADIE and can show the project's most recent analogous fictional result alongside it. Loading the local assessment makes no provider request. The calibration covers only the minimum-length predicate. The full password policy, fine-grained overrides and arbitrary directory questions remain separate.

## Public decision table and private application

The policy-table workflow submits all seven nonempty combinations of PASS, FAIL and UNKNOWN as public examples. The model returns one structured row per combination with a conclusion and the state of checks that support it. ADIE checks that every combination appears exactly once and independently validates every decision and attribution. It stores only verified tables for local use. The model does not receive a snapshot selector, directory values, control identifiers, observed outcomes or evidence IDs.

Opening a snapshot's policy explanations applies the last verified table locally to fresh, applicable built-in control predicates. An explanation appears only if it agrees with the ordinary compliance engine. The supporting checks link directly to the captured evidence when it exists. Approved exceptions keep their normal compliance status. Model errors leave earlier verified tables available.

Use the following benchmark to request three independent tables from the pinned model.

~~~bash
.venv/bin/python -m tools.cloud_evaluation --policy-table --repetitions 3 \
  --output .adie/openrouter-policy-tables.json
~~~

The Evidence assistant asks for a public table by sending an empty request to `POST /api/v1/projects/{project}/assistant/policy-table`. Use `GET /api/v1/projects/{project}/snapshots/{snapshot_id}/policy-explanations` to retrieve local results without an external request.

To exercise the same workflow against fresh native lab evidence and the built console, run the browser acceptance with `--policy-cloud`.

~~~bash
npm --prefix web run build
.venv/bin/python -m tools.intelligence_acceptance --headed --policy-cloud \
  --output .adie/policy-explanations-acceptance
~~~

The browser checks the returned table identity and matches each local explanation's status against ADIE compliance. It checks that every referenced evidence ID belongs to the captured snapshot. This compares the application of the public table with the deterministic baseline. It does not measure open-ended model analysis of directory facts.

Three benchmark requests returned HTTP 200 and produced verified tables. Across the 21 rows, all 21 decisions and all 21 evidence-state attributions matched the deterministic specification. Median latency was 16.94 seconds, with a range of 14.54 to 23.44 seconds. The first separate browser request returned HTTP 200 with an invalid tool response after 20.93 seconds. ADIE discarded the response and produced no table from that attempt.

The browser retry returned a verified table in 13.39 seconds. ADIE applied it locally to 52 applicable controls in the native lab capture. All 52 statuses matched the deterministic baseline, and every cited evidence ID resolved to the captured snapshot. Chromium reported zero page errors, and the workspace restore recovered the stored table. The frontend build and all 80 regression tests passed.
