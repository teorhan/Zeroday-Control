# Actual Measurements

## v7.1 — rag.zip: Ollama Embeddings (`nomic-embed-text`) and Standalone RAG Application (December 2, 2026)

As required by the course submission guidelines, RAG embeddings are now generated using Ollama:
`nomic-embed-text` (274 MB, 768 dimensions, digest `0a109f422b47`).
Measurements were obtained using `zeroday_rag.py eval` on Windows and Docker with
`ubuntu:24.04` / Python 3.12. Both environments produced identical results
([rag-cli-nomic-eval.json](rag-cli-nomic-eval.json)).

| Retriever (46 documents, 161 section-based chunks) | Development (44) hit@1 / hit@3 / MRR | Holdout (20) hit@1 / hit@3 / hit@5 / MRR |
| --- | ---: | ---: |
| Dense only (nomic, synonym-expanded query) | 0.705 / 0.864 / 0.78 | 0.50 / 0.75 / 0.80 / 0.634 |
| Turkish BM25 only (chunk level) | 0.886 / 1.0 / 0.939 | 0.70 / 0.90 / 1.0 / 0.808 |
| **Hybrid, weighted RRF (dense 1, BM25 3)** — `ask` default | 0.795 / 0.955 / 0.878 | **0.75 / 0.95 / 1.0 / 0.846** |
| In-filter RAG (section-level BM25, Open WebUI filter) | 0.909 / 1.0 / 0.951 | 0.70 / 0.90 / 1.0 / 0.808 |
| Open WebUI 0.13.5 native retrieval, Ollama `nomic-embed-text` + hybrid ([owui-e2e-v7-nomic.md](owui-e2e-v7-nomic.md)) | 0.432 / 0.773 / 0.591 | — |

Open WebUI performs better with nomic than with MiniLM (hit@3 0.71). However,
it remains behind the CLI because Open WebUI does not add the `search_query:`
prefix or perform synonym expansion. Therefore, in-filter Turkish BM25 remains
enabled in Open WebUI. Three validation conversations (SQLi line 4/CWE-89/Risky,
command injection/Risky, and the dice question answered "No") were answered
correctly within 10–15 seconds.

Development process (all decisions were made using the development set;
holdout results were reported only):

1. Fixed-length chunks of 1000 characters + nomic: dense holdout hit@3 **0.65**;
   equally weighted RRF hybrid performed worse than BM25 (0.80 vs 1.0).
2. Query expansion using a synonym dictionary (mostly English equivalents):
   dense holdout hit@3 increased from 0.65 to **0.80**.
3. BM25 weights of 1 / 1.5 / 2 / 3 / 4 were tested. A weight of 3 was selected
   because 4 overfitted the development set.
4. Chunking based on `##` sections (similar to Open WebUI's Markdown header
   splitter), with document titles and keywords included in the searchable text:
   hybrid holdout hit@1 increased from 0.60 to **0.75**, and hit@3 increased
   from 0.90 to **0.95**. After this step, hybrid retrieval outperformed
   standalone BM25 on the holdout set.

Response quality (`ask`/`review`, `qwen2.5:3b`, temperature 0, seed 42;
outputs are provided in Section 5 of TUTORIAL.md):

- In question-answering mode, the 3B model initially applied code review rules
  ("Summary:", "Decision:") to general questions and provided an incorrect
  recommendation (`jsonpickle`) for the pickle question. Code review-specific
  rules were moved from the system instructions to the facts block, context
  was placed before the question (with the question at the end), and chunks
  were reduced to section level. The dice and pickle responses were validated.
  Remaining errors include the hallucinated `secrets.randint` function and
  unnecessary use of `shlex.quote` in command remediation.
- Code review: SQLi and command injection were identified with the correct
  line number, CWE, and risk classification. A safe parameterized query was
  classified as "Safe" using the `grounding.visible_protection` hint
  (previously classified as "Uncertain"). The LLM01 warning is now displayed
  in a model-independent status line.
- The model left the "Assessment" field empty regardless of its position.
  The field was removed, and the rationale is now provided by AST analysis.

## v7 — `qwen2.5:3b` (General-Purpose Model) + OWASP Hardening (December 1, 2026)

As required by the course, the general-purpose `qwen2.5:3b` model
(digest `357c53fb659c`) was used instead of the code-specialized
`qwen2.5-coder:3b`. The same 40 files and manifest were used.
The manifest and previous reports were not modified.

| Metric (TP/FN/FP) | v6 coder (replay) | v7 initial run | v7 final (fresh run) |
| --- | ---: | ---: | ---: |
| Strict CWE+line, candidate | 18/2/4 | 18/2/11 | 18/2/9 |
| Strict CWE+line, agent-supported | 14/6/2 | 16/4/9 | **15/5/4** |
| Type+line, candidate | 20/0/2 | 20/0/9 | 20/0/7 |
| Type+line, agent-supported | 16/4/0 | 18/2/7 | **17/3/2** |
| Agent-supported false alarm rate in safe files | 0% | 15% | **0%** |
| Completed | 40/40 | 40/40 | 40/40 (27 min, CPU) |

- **Initial run:** The general-purpose model marked safe variants as supported,
  including an IP-validated command list, `is_relative_to`,
  `login_required`+`abort`, game dice, and an `mktemp` path.
- Three AST-based rules were added: (1) when category-specific visible
  protection exists, agent support is downgraded to "Insufficient evidence"
  rather than rejected; (2) randomness without a security context
  (token/password/reset/OTP-related names, etc.) is not automatically supported;
  (3) application-generated paths such as `tempfile.mktemp()` are not
  considered path traversal candidates.
  [Replay](qwen25-3b-v7-replay.md), using the same raw decisions, reduced
  agent-supported false positives from 7 to 5 using only the first rule.
- **v7 final:** No agent-supported false alarms occurred in safe files.
  The remaining two agent-supported type+line false positives are new SSRF
  candidates in `case_037/039`: `requests.get(url)` actually retrieves a URL
  supplied by the caller, but the manifest expects only TLS (CWE-295) findings
  in these files. The other two FP/FN cases under the strict metric result
  from the CWE-94/CWE-95 labeling difference.
- Model calls are not deterministic. Agent-supported true positives varied
  between 16 and 15 across two fresh runs (`case_009` Path Traversal and
  `case_033` access control remained uncertain). Candidate-level type+line
  detection remains at 20/20.
- [v7 final report](qwen25-3b-v7-final.md) · [v7 initial report](qwen25-3b-v7.md) · [replay](qwen25-3b-v7-replay.md)

### RAG — Actual Open WebUI 0.13.5 Evaluation and In-Filter RAG

Document-level evaluation: Is the expected document among the first k distinct
retrieved documents? Open WebUI results were measured using the
`/api/v1/retrieval/query/collection` endpoint of the actual Docker deployment
([owui-e2e-v7.md](owui-e2e-v7.md)).

| Retriever (46 documents) | Question set | hit@1 | hit@3 | hit@5 |
| --- | --- | ---: | ---: | ---: |
| Open WebUI, default embedding (MiniLM) + hybrid, raw question | development (44) | 0.48 | 0.71 | 0.80 |
| Open WebUI + default query generation (chat workflow)* | development | 0.49 | 0.71 | 0.76 |
| Open WebUI + English query template* | development | 0.51 | 0.76 | 0.78 |
| **In-filter RAG** (Turkish-compatible BM25 + synonyms) | development (44) | **0.91** | **1.00** | 1.00 |
| **In-filter RAG** | **holdout (20, not used during tuning)** | **0.70** | **0.90** | 1.00 |

\* Measured using the initial 48-document version, before the central documents
were removed.

- Without a reranker in Open WebUI, BM25 only expands the candidate pool;
  the embedding model determines the final ranking (verified using the
  `RerankCompressor` source code). English MiniLM performed poorly on
  Turkish questions.
- `qwen2.5:3b` could not be used as an embedding model: Ollama 0.40.19
  returned `501: ... Start it with --embeddings`.
- Two central documents (index and response format) covering all topics
  were removed from the knowledge base because they interfered with retrieval.
- The development questions and synonym dictionary were prepared by the
  same person. The holdout results provide a more realistic estimate.
- Response accuracy: Three validation questions were answered correctly
  in actual Open WebUI conversations (SQLi line 4/CWE-89/Risky, command
  injection + LLM01 warning, and the dice question answered "No").
  The 3B model sometimes leaves the "Assessment" field empty.
- Open WebUI workflow experiments (filter + RAG + system instructions,
  actual model): [v1](webui-smoke-qwen25-3b-v1.md) copied template
  placeholders and answered the dice question incorrectly.
  After introducing a response structure, LLM01 comment detection,
  dual-mode instructions, and an FAQ document,
  [v4](webui-smoke-qwen25-3b-v4.md) identified SQLi and command injection
  with the correct line numbers, CWE identifiers, and remediation,
  and answered the dice question with "No".
  However, v4 omitted the LLM01 warning sentence that appeared in v3.
  The 3B model does not consistently follow instructions across runs.

# Previous Measurements — October 27, 2026

The results in this directory were measured using the existing
**local `qwen2.5-coder:3b`** model.
Source files were not executed, and test expectations were not provided
to the agents. Success metrics were not fabricated, and errors were not
counted as successful detections.

## Final Status: Fresh Qwen v5 Evaluation and v6 Final Report

| Metric | Previous | Fresh actual Qwen v5 | v6 final layer using the same raw records |
| --- | ---: | ---: | ---: |
| Strict CWE+line candidate TP/FN/FP | 1/19/4 | 16/4/4 | 18/2/4 |
| Strict candidate detection rate | 5% | 80% | 90% |
| Strict, agent-supported only TP/FN/FP | 1/19/4 | 14/6/2 | 14/6/2 |
| Type+line candidate TP/FN/FP | 2/18/3 | 18/2/2 | 20/0/2 |
| Type+line agent-supported TP/FN/FP | 2/18/3 | 16/4/0 | 16/4/0 |
| Completed files | 39/40 | 40/40 | Same 40/40 records |

**v6 is not a new model run.** Only the deterministic final reporting
layer was rerun, without modifying the actual Qwen decisions or round
history from v5. A source-supported risk from the first round was not
automatically considered disproven by uncertainty in the second round.
Two additional missed detections were retained **only as uncertain candidates**;
the number of model-supported findings was not increased.
Therefore, the 100% candidate detection rate should not be interpreted
as verified success.

Seven candidates with the correct type and location were rejected by
the verifier in at least one round:
`case_009`, `011`, `013`, `015`, `025`, `027`, `033`.
Three were supported in the subsequent round. Two Path Traversal and
two weak randomness candidates remain uncertain.
No vulnerability family was completely lost in the final layer;
**verification remained incomplete for four candidates**.

The two FN/FP cases under the strict metric result from the CWE-94/CWE-95
classification difference for Code Injection; the correct source lines
were identified. The other two false candidates are `case_028.py`
(randomness used for game dice) and `case_029.py` (an additional Path
Traversal finding in a temporary file example), both of which remain
uncertain. No false positives occurred among supported type+line findings.
This is a small development collection and does not guarantee performance
on unseen code or the detection of all vulnerabilities.

- [Final before/after comparison](final-v6-comparison.md) · [JSON](final-v6-comparison.json)
- [Final reporting layer](qwen3b-final-v6.md) · [JSON preserving raw traces](qwen3b-final-v6.json)
- [Fresh actual Qwen evaluation on 40 files](qwen3b-grounded-v5.md) · [JSON](qwen3b-grounded-v5.json)
- [Initial failure classification](failure-audit.md) · [Integrity check for previous files and raw traces](integrity-check.json)
- The [v4 intermediate evaluation](qwen3b-ast-v4.md) produced 31 strict
  false positives. This poor result was also preserved, demonstrating
  the need to verify category-specific operation evidence in the source.
- The [verifier label experiment](verifier-input-probe.json) and
  [true/false question experiment](verifier-boolean-probe.json) demonstrate
  that support/rejection labels may contradict their rationales.
  These are not full benchmark evaluations.

**78 automated tests passed.** A genuine holdout set, an external benchmark,
model accuracy on large files, and the 7B model were not evaluated.
The v3 and earlier results below represent intermediate development stages.

## New Candidate-Based v3 Evaluation

A new report was saved separately while preserving the same 40 source
files and test expectations:

| Metric | Before | After |
| --- | ---: | ---: |
| Strict CWE+line candidate detection | 1/20 (5%) | 18/20 (90%) |
| Strict false positives | 4 | 7 |
| Type+line candidate detection (same CWE family) | 2/20 (10%) | 20/20 (100%) |
| False positives under the type metric | 3 | 5 |
| Agent-supported strict detection | 1/20 | 0/20 |
| Completed files | 39/40 | 40/40 |

**This increase measures the retention of uncertain candidates,
not verified success.** All new candidates have the status
`Insufficient evidence`. Raw verifier rejection decisions for 20 candidates
with the correct type and location were retained as uncertain candidates
because the claimed protection did not match the source facts.
Model-supported automatic verification still cannot be considered successful.

The two strict false negatives result from the CWE-94/CWE-95 difference
in `case_013.py` and `case_015.py`; the correct vulnerability type and
source line were identified. Neither the manifest nor the previous
metric was modified to conceal this difference.
False candidates in safe files occurred in `case_006.py`, `case_008.py`,
and `case_028.py`. Additional Path Traversal claims were also counted
as false positives under the type metric.

- [Counts and incidents for each failure category](failure-audit.md) · [Detailed JSON](failure-audit.json)
- [Before/after metrics and stage-level losses](ast-v3-comparison.md) · [JSON](ast-v3-comparison.json)
- [New 40-file report](qwen3b-ast-v3.md) · [JSON with raw decision traces](qwen3b-ast-v3.json)
- `ast-pilot-v3.*` and `ast-pilot-v3-facts.*` are intermediate experiments
  conducted on the first four files. They should not be used as substitutes
  for full-collection or independent performance evaluations.

**68 automated tests passed.** Hash and tag comparisons confirmed that
the previous three reports, collection source files, and expectations
remained unchanged. Accuracy on large files, a genuine holdout set,
an external benchmark, and actual 7B model performance were not evaluated.
The results of earlier stages below belong to their respective
development periods and have been preserved.

## Results

| Stage | Files | Completed | Expected vulnerabilities | Matched (TP) | Missed (FN) | False positives (FP) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial full development collection | 40 | 39 | 20 | 1 | 19 | 4 |
| Preserved initial-version examples | 3 | 3 | 2 | 0 | 2 | 0 |
| Limited recheck after code presentation/matching improvements | 8 | 8 | 4 | 0 | 4 | 0 |

In these evaluations, candidate-level and agent-supported TP/FP counts
were identical. In the initial collection, the detection rate under the
CWE+line metric was **5%**, with a precision of **20%**.
One of the 20 safe files produced a false alarm
(**5% file-level false alarm rate**).
The verification request for one file exceeded the context budget,
and the file was counted as incomplete.

In the final eight-file evaluation, four expected vulnerabilities
were not matched. Zero false positives does not indicate good model
performance under these conditions, since the system also missed
vulnerabilities. Some candidates failed to match due to hallucinated
or incorrect line numbers, quotations, or CWE identifiers.
Details are preserved in the round history within the JSON files.

## How to Interpret the Development Stages

- **40-file evaluation:** Corresponds to the version with AST analysis
  and chunking, where numbered source listings were provided in JSON
  and exact source-line quotations were required.
- **3 legacy examples:** Evaluated separately during the same stage.
  Passing unit tests did not mean that the actual model correctly
  identified vulnerabilities in the legacy examples; two vulnerabilities
  were missed.
- **8-file recheck:** Source code was provided as plain text with a
  global line number column. Matching was updated to accept exact
  short code excerpts from the specified line and Markdown code fences.
  The repetition penalty was also adjusted.
  This subset consists of four safe and four unsafe files selected
  from the development collection.
  The complete set of 40 files was not reevaluated after this stage.
- Do not directly compare different stages or different subsets as
  percentage improvements. These files do not constitute a claim
  of independent benchmark performance.

## Reports

- [Readable report for the 40-file collection](qwen3b-corpus.md) · [Full JSON](qwen3b-corpus.json)
- [Readable report for legacy examples](qwen3b-legacy.md) · [Full JSON](qwen3b-legacy.json)
- [Report for the final limited recheck](qwen3b-recheck.md) · [Full JSON](qwen3b-recheck.json)

Each report separately lists detections, missed vulnerabilities, and
false positives for each file. The JSON files contain actual model
findings, agent assessments, programmatic evidence checks, execution
times, errors, and source SHA-256 values.

## Automated Checks and Unevaluated Areas

- **51 automated tests passed.** Previous test coverage was preserved,
  and new evidence/CWE fields were added to the finding schema.
  The interface, AST analysis, aliases, call relationships, line coverage
  in large files, single-retry limit, rejection of fabricated evidence,
  partial failures, and evaluation calculations were tested using
  mock responses.
- The updated Streamlit server was launched locally and returned
  an HTTP 200 response.
- Actual model detection performance on large or chunked files,
  files not yet provided by the instructor, and independent external
  benchmarks were not evaluated.
- No model was downloaded, and no paid or external LLM was used.
  No commit or push was performed.

## Assessment

AST context, source evidence verification, and transparent failure
reporting are implemented. However, **the detection quality of the
current 3B model cannot be considered reliable for unseen code
provided by the instructor**.

Unit tests only verify application behavior. After selecting a new
model or configuration, the same collection should be reevaluated,
followed by holdout files prepared by a different person without
modifying the instructions.

Switching to the previously installed 7B model is possible through
a configuration change. The 7B model was not evaluated in this study.
