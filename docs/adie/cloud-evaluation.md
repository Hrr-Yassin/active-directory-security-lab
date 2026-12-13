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
