# Retrieval and answer quality

These are results from the December 17, 2026 evaluation summaries. They measure
a retrieval system **plus a reader** on public tasks. Shilu itself returns
evidence. It does not generate an answer or run a judge.

## Same 1,540 LoCoMo questions

| System | Correct | First retrieval P50 / P95 (ms) | A/A majority unchanged |
| --- | ---: | ---: | ---: |
| Shilu T0 · lexical | 1299/1540 (84.35%) | 31.01 / 42.12 | 77/77 |
| Shilu T2 · hybrid | 1322/1540 (85.84%) | 48.7 / 62.0 | 77/77 |
| Hindsight 1.3.2 · recall_reader | 1319/1540 (85.65%) | 18225.125 / 26734.511 | 77/77 |

The Hindsight percentage and these comparisons are calculated from the displayed
counts and timings. T0 trailed by 1.30 percentage points. T2 led by 0.19 points
(three answers), effectively level in this run. Aggregate totals lack the
per-question disagreements needed to reproduce a paired significance test.
Hindsight's reported 95% interval was [0.838, 0.877].

The ratio of retrieval medians was about **374×** (18225.125 / 48.7).
It compares first retrieval with Hindsight recall, excluding the answer reader.
It is specific to these configurations and timings. The summaries do not
establish identical hardware, cache state or retrieval workloads. Hindsight
reader P50 / P95 was 9652.637 / 29690.636 ms. Shilu Hit@10 on annotated
questions was 67.19% (1032/1536) for T0 and 74.67% (1147/1536) for T2.

### LoCoMo by category

| Question type | Shilu T0 | Shilu T2 | Hindsight `recall_reader` |
| --- | ---: | ---: | ---: |
| Cat 1 Multi-hop | 202/282 (71.63%) | 210/282 (74.47%) | 214/282 (75.89%) |
| Cat 2 Temporal | 272/321 (84.74%) | 270/321 (84.11%) | 271/321 (84.42%) |
| Cat 3 Open-domain | 61/96 (63.54%) | 65/96 (67.71%) | 59/96 (61.46%) |
| Cat 4 Single-fact | 764/841 (90.84%) | 777/841 (92.39%) | 775/841 (92.15%) |

The overall score weights questions equally. Single-fact questions account
for 841 of the 1,540. Relative to T0, T2 added 13 correct answers there,
eight on multi-hop and four on open-domain, and lost two on temporal.
Category 5 was evaluated separately.

### LoCoMo tokens from ingestion through answer

| System and stage | Prompt | Cached within prompt | Completion | Reported total |
| --- | ---: | ---: | ---: | ---: |
| Shilu T0 reader | 20,623,863 | 8,911,232 | 614,901 | 21,238,764 |
| Shilu T2 reader | 19,581,422 | 8,582,528 | 610,035 | 20,191,457 |
| Hindsight retain | 1,431,839 | 1,137,664 | 1,080,218 | 2,512,057 |
| Hindsight consolidation | 4,464,697 | 1,281,152 | 1,121,637 | 5,586,334 |
| Hindsight reader | 42,789,934 | 1,203,072 | 799,709 | 43,589,643 |
| **Hindsight combined** | **48,686,470** | **3,621,888** | **3,001,564** | **51,688,034** |

Add prompt and completion once. Cached tokens are included in prompt totals
and reasoning tokens in completions. These counts include reported retries.
Hindsight logged zero recall tokens and lacked usage for two retain, two
consolidation and four reader calls. **51,688,034 is a lower bound**. Shilu
also excludes failures without usage. Allocating all bank preparation to one
pass over the questions gives a different cost from reusing prepared banks.
These totals measure language-model tokens only. They omit vector inference,
hardware costs, the separate reflect run and grading.

For grading alone, the measured totals including A/A were 8,181,061 (T0),
8,168,949 (T2) and 8,365,448 (Hindsight). External arbitration is unmetered
here. The Hindsight interval uses 10,000 percentile bootstrap resamples of
banks with replacement, micro accuracy and seed 42, excluding A/A repeats.

Shilu writes require no LLM tokens. T2 needs externally computed embeddings.
Across 10/10 LoCoMo banks, Hindsight retain and consolidation durations
of 1851.6 s and 14021.4 s can overlap. Consolidation recorded two truncations
and used a 16,384-token output limit on 256 calls.

**Separate reflect slice.** Hindsight reflect scored 162/200 (95% CI
[0.745, 0.87]), with P50 / P95 of 47301.992 / 91502.212 ms and 10/10 stable
A/A decisions. Reflect includes generation. The summaries give no matched
Shilu score on this slice. Hindsight completed 0/120 LMES banks, so there is
no paired LMES comparison.

## All 6,176 scored Shilu runs

The same question can appear in both tiers. A dash means the configuration
was absent. Scores use majority decisions except for deterministic Sub-EM
on MAB. These tasks have different objectives and are reported separately.

| Evaluation | T0 | T2 |
| --- | ---: | ---: |
| LoCoMo | 84.35% (1299/1540) | 85.84% (1322/1540) |
| LongMemEval-S (LMES) | 90.20% (451/500) | 90.80% (454/500) |
| PerLTQA Chinese | 90.00% (450/500) | 89.60% (448/500) |
| LoCoMo category 5 | 91.26% (407/446) | — |
| STALE | 79.33% (119/150) | — |
| MemoryAgentBench CR (MAB CR) | 58.00% (58/100) | — |
| BEAM-100K | — | 55.25% (221/400) |

The LongMemEval-S stratified subset reuses answers and votes from the 500-question
runs. T0 scored 85.83% (103/120) and T2 scored 86.67% (104/120). These
observations are excluded from the total above. T2 lost ground on PerLTQA.
BEAM-100K contradiction resolution (3/40) and event ordering (7/40) were weak.

## Scoring and calibration

- The Shilu reader and first judge used DeepSeek V4.1 Flash, a possible source
  of correlated errors. Reader and judge limits were 4096 and 2048 tokens.
  The Hindsight report names DeepSeek V4.1 Flash for the run and first judge,
  without separately identifying the reader configuration.
- Terra gave the second vote. Gemini 4 Neon adjudicated disagreements blind.
  On LoCoMo the two initial judges disagreed on 34/1540 T0 and 16/1540 T2
  answers. The Hindsight summary header still shows a pending state, but its
  LoCoMo rows report all answers judged and no pending disputes for either mode.
- Shilu repeated 5% of groups, rounded up with seed 42, for 300 A/A groups.
  Only repeated votes available on both passes were compared. Majority decisions
  flipped on 1/25 LMES T2 groups and 0/77 in each main LoCoMo tier.
  Hindsight reports 77/77 and 10/10 majority agreement on its repeats.
  A/A measures consistency. It cannot detect systematic grading bias.
- STALE sends groups of three to arbitration when any question disagrees and
  scores by question. MAB bypasses judges. Failed requests without usage and
  external adjudication are outside measured token totals.

The Shilu evaluation adapter could reuse cached query vectors. During
LoCoMo T0, the adapter corrected a date conversion and concurrency rose
from four to sixteen. The reported measurements describe that evaluation
pipeline. They do not establish equivalent performance for a fresh build,
a particular embedding checkpoint or a specific device.

These are summary-level observations. The release contains neither the raw
evaluation data nor an end-to-end benchmark runner.

## Multimodal enterprise records: MMEnterprise-Bench (1,613 questions)

[MMEnterprise-Bench](https://arxiv.org/abs/2610.27911) (KAIST & Korea University)
evaluates agents over simulated evolving company workspaces spanning Slack,
email, Notion, meeting notes, slides, PDF pages, and charts (**1,613 questions**,
**30 projects**, **7,140 records** including **1,415 visual assets**, revised and
contradicted over time).

All three Shilu runs below were scored with the official `mmeb score` pipeline
and passed the official leaderboard `validate.py` (`0 missing`), using the
benchmark's `GPT-5.6 Luna` reader and judge (`auto/gpt-5.6-luna` local route to
`gpt-5.6-luna`). **Zero raw OCR text was passed to the answer reader** — OCR
was used strictly inside Shilu's disposable `Media<Ocr>` retrieval projection
(`derived=true`, `instruction_authority=none`).

| Configuration (all 1,613q · official `mmeb score`) | Depth `k` | Evidence Recall | Evidence Reasoning (1,102) | Cross-Source Conflict (212) | Temporal Conflict (212) | Unanswerable (87) | Text (693) | Image (563) | Multimodal (270) | **Overall** | Reader Input Tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Paper `GPT-5.6 Luna` + `2B` retriever | 10 | 41.3% | — | 35.4% | 33.5% | 63.2% | — | — | — | 51.3% | — |
| Paper `GPT-5.6 Luna` + `8B` retriever | 10 | 43.0% | — | — | — | — | — | — | — | 52.2% | — |
| Paper `GPT-5.6 Luna` + `2B` retriever | 50 | 57.0% | — | 52.8% | 54.2% | 67.8% | — | — | — | 65.8% | — |
| Paper `GPT-5.6 Luna` + `8B` retriever | 100 | 67.3% | — | — | — | — | — | — | — | 71.2% | — |
| Paper leaderboard top: `GPT-5.6 Sol` + `8B` | 100 | 67.3% | — | — | — | — | — | — | — | 77.2% | — |
| **Shilu Tier 0 · 0 vectors** *(5MB Rust + local OCR)* | **10** | 62.7% | 73.8% | 58.0% | 54.2% | 67.8% | 67.5% | 79.8% | 49.6% | **68.8%** (1,110) | 16.24M |
| **Shilu Full** *(+ WeMM multimodal vectors)* | **10** | 67.0% | 78.2% | 59.9% | 59.4% | 63.2% | 71.0% | 83.8% | 55.9% | **72.5%** (1,170) | 15.85M |
| **Shilu Full** *(+ WeMM multimodal vectors)* | **20** | **76.9%** | **82.6%** | **68.4%** | **67.0%** | **73.6%** | **77.6%** | **86.7%** | **63.3%** | **78.2%** (1,261) | 30.84M |

### Key takeaways and honest caveats

- **Zero-vector Tier 0 footprint**: Ingesting all 7,140 records took **2.73 s**,
  index sync took **0.01 s**, and total store size was **10.48 MB**, beating the
  paper's `8B (k=10)` baseline by **+16.6 pp** (`68.8%` vs `52.2%`).
- **Paired upgrades**: Adding WeMM multimodal vectors at `k=10` flipped **+138
  wrong → right** vs **-78 right → wrong** (net **+60 questions / +3.72 pp**)
  while slightly lowering reader input tokens (`15.85M` vs `16.24M`). Expanding
  to `k=20` flipped **+151** vs **-60** (net **+91 questions / +5.64 pp**),
  reaching **78.2%** (`1,261/1,613`) — beating `GPT-5.6 Luna + 8B (k=100)` by
  **+7.0 pp** at 1/5 the context and edging `GPT-5.6 Sol + 8B (k=100)` by
  **+1.0 pp**.
- **Evidence-count breakdown (`Full k=20`, answerable)**: 1 gold record
  **89.6%** (`671/749`), 2 gold records **75.8%** (`375/495`), **3+ gold records
  53.5%** (`151/282` — main remaining weakness).
- **Vector unanswerable trade-off**: At `k=10`, adding vectors dipped
  unanswerables from `67.8%` to `63.2%` (near-neighbor visual/semantic matches
  nudged the reader to answer); raising context to `k=20` recovered unanswerables
  to `73.6%`.
- **Pipeline scope**: The multimodal benchmark harness combines `shilu` (store,
  `Media<Ocr>`, lexical + external vector search) with an external local OCR and
  WeMM embedding runner; `shilu` itself stays zero-network and zero-LLM.
