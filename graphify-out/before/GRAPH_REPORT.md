# Graph Report - Zeroday-Control  (2026-12-01)

## Corpus Check
- Large corpus: 105 files · ~783,211 words. Semantic extraction will be expensive (many Claude tokens). Consider running on a subfolder.

## Summary
- 294 nodes · 753 edges · 10 communities
- Extraction: 96% EXTRACTED · 4% INFERRED · 0% AMBIGUOUS · INFERRED: 32 edges (avg confidence: 0.87)
- Token cost: 94,557 input · 0 output

## Community Hubs (Navigation)
- Analiz Ajanı ve Tutarlılık
- Ölçüm ve Karşılaştırma Araçları
- AST Bağlam ve Parçalama
- Ölçüm Aşamaları (Belgeler)
- Ollama İstemcisi ve Ayarlar
- Streamlit Arayüzü ve Rapor
- Girdi Doğrulama ve UI Testleri
- Son Dayanak (Grounding) Katmanı
- Ajan Akış Testleri
- AST Aday Üretimi

## God Nodes (most connected - your core abstractions)
1. `AnalysisError` - 33 edges
2. `make_chunks()` - 28 edges
3. `find_candidates()` - 24 edges
4. `run_scan()` - 22 edges
5. `analyze()` - 18 edges
6. `check_evidence()` - 18 edges
7. `verify()` - 17 edges
8. `ModelFlowTests` - 15 edges
9. `match_findings()` - 14 edges
10. `chat_json()` - 14 edges

## Surprising Connections (you probably didn't know these)
- `Holdout Evaluation of Unseen Code` --references--> `match_findings()`  [INFERRED]
  tests/holdout/README.md → evaluate.py
- `Protection Claim vs AST Facts Consistency Check` --references--> `check_decision()`  [INFERRED]
  projebilgisi.md → consistency.py
- `Ollama Client (ollama_client.py)` --references--> `chat_json()`  [INFERRED]
  projebilgisi.md → ollama_client.py
- `Max One Re-analysis and Re-verification per Chunk` --references--> `run_scan()`  [INFERRED]
  projebilgisi.md → pipeline.py
- `AST Pre-Analysis` --references--> `make_chunks()`  [INFERRED]
  projebilgisi.md → source_context.py

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Two-Agent Grounded Scan Pipeline** — projebilgisi_ast_pre_analysis, projebilgisi_chunking_strategy, projebilgisi_ast_candidate_generation, projebilgisi_security_analyzer_agent, projebilgisi_source_evidence_construction, projebilgisi_security_verifier_agent, projebilgisi_single_reanalysis_loop, projebilgisi_central_cwe_taxonomy, projebilgisi_operation_type_grounding [EXTRACTED 1.00]
- **Evaluation Metric Suite** — projebilgisi_strict_cwe_line_metric, projebilgisi_candidate_vs_supported_metrics, projebilgisi_type_family_metrics, evaluate_match_findings [INFERRED 0.85]
- **Measurement Stage Progression (initial to v6)** — evaluation_results_readme_initial_corpus_measurement, evaluation_results_readme_recheck_8_files, evaluation_results_readme_v3_candidate_measurement, evaluation_results_readme_v4_interim, evaluation_results_readme_qwen_v5_measurement, evaluation_results_readme_v6_final_layer [EXTRACTED 1.00]

## Communities (10 total, 0 thin omitted)

### Community 0 - "Analiz Ajanı ve Tutarlılık"
Cohesion: 0.12
Nodes (13): analyze(), analyze_candidates(), audit(), main(), check_decision(), check_evidence(), AnalysisError, chat_json() (+5 more)

### Community 1 - "Ölçüm ve Karşılaştırma Araçları"
Cohesion: 0.11
Nodes (17): compare(), enriched(), main(), calculate_metrics(), diagnose_row(), evaluate(), evaluation_markdown(), load_manifest() (+9 more)

### Community 2 - "AST Bağlam ve Parçalama"
Cohesion: 0.09
Nodes (11): source_payload(), File Size and Context Budget Limits, dotted_name(), encoded_size(), inspect_source(), make_chunks(), add_related(), numbered_lines() (+3 more)

### Community 3 - "Ölçüm Aşamaları (Belgeler)"
Cohesion: 0.08
Nodes (29): CWE-94 vs CWE-95 Code Injection Label Mismatch, Initial 40-File Measurement (1 TP / 19 FN / 4 FP), Fresh Qwen v5 Grounded Measurement (16/4/4 strict), Real Measurements Report (27 Oct 2026), Limited 8-File Recheck and 3 Legacy Examples, v3 Candidate-Based Measurement (18/20 strict, 0/20 agent-supported), v6 Final Layer Result (18/2/4 strict, 20/0/2 type+line), Verifier Label and Boolean Probes (+21 more)

### Community 4 - "Ollama İstemcisi ve Ayarlar"
Cohesion: 0.11
Nodes (8): check_model(), NoRedirect, request_json(), AnalyzerTests, ClientTests, finding(), review(), VerifierTests

### Community 5 - "Streamlit Arayüzü ve Rapor"
Cohesion: 0.11
Nodes (5): deduplicate(), report_text(), run_scan(), EvidenceTests, PipelineTests

### Community 6 - "Girdi Doğrulama ve UI Testleri"
Cohesion: 0.10
Nodes (3): decode_source(), validate_source(), AppTests

### Community 7 - "Son Dayanak (Grounding) Katmanı"
Cohesion: 0.17
Nodes (10): v4 Interim Measurement (31 strict FP), ground_finding(), ground_findings(), visible_protection(), candidate_metrics vs supported_metrics, Central CWE Taxonomy (taxonomy.py), Verification Statuses (Destekleniyor/Şüpheli/Yetersiz kanıt/Reddedildi), refinalize() (+2 more)

### Community 8 - "Ajan Akış Testleri"
Cohesion: 0.22
Nodes (3): anchored_finding(), context_for(), ModelFlowTests

### Community 9 - "AST Aday Üretimi"
Cohesion: 0.22
Nodes (8): find_candidates(), add(), owner(), resolve(), scope_name(), static(), target(), CandidateTests

## Knowledge Gaps
- **12 isolated node(s):** `Example Upload Files (safe/sql_injection/command_injection)`, `File Size and Context Budget Limits`, `candidate_metrics vs supported_metrics`, `compare_evaluations.py (hash-checked before/after comparison)`, `audit_failures.py Failure Classification` (+7 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 70 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AnalysisError` connect `Analiz Ajanı ve Tutarlılık` to `Ölçüm ve Karşılaştırma Araçları`, `AST Bağlam ve Parçalama`, `Ollama İstemcisi ve Ayarlar`, `Streamlit Arayüzü ve Rapor`, `Girdi Doğrulama ve UI Testleri`, `Ajan Akış Testleri`?**
  _High betweenness centrality (0.159) - this node is a cross-community bridge._
- **Are the 5 inferred relationships involving `AnalysisError` (e.g. with `evaluate()` and `AppTests`) actually correct?**
  _`AnalysisError` has 5 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Example Upload Files (safe/sql_injection/command_injection)`, `File Size and Context Budget Limits`, `candidate_metrics vs supported_metrics` to the rest of the system?**
  _12 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Analiz Ajanı ve Tutarlılık` be split into smaller, more focused modules?**
  _Cohesion score 0.12317073170731707 - nodes in this community are weakly interconnected._
- **Why does `match_findings()` connect `Ölçüm ve Karşılaştırma Araçları` to `Ölçüm Aşamaları (Belgeler)`, `Girdi Doğrulama ve UI Testleri`?**
  _High betweenness centrality (0.104) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `make_chunks()` (e.g. with `AST Pre-Analysis` and `Function/Class-Boundary Chunking with Global Line Numbers`) actually correct?**
  _`make_chunks()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `Ölçüm ve Karşılaştırma Araçları` be split into smaller, more focused modules?**
  _Cohesion score 0.11341463414634147 - nodes in this community are weakly interconnected._