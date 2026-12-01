# Graph Report - Zeroday-Control  (2026-12-01)

## Corpus Check
- Large corpus: 177 files · ~1,028,655 words. Semantic extraction will be expensive (many Claude tokens). Consider running on a subfolder.

## Summary
- 454 nodes · 1145 edges · 13 communities (11 shown, 2 thin omitted)
- Extraction: 94% EXTRACTED · 6% INFERRED · 0% AMBIGUOUS · INFERRED: 68 edges (avg confidence: 0.86)
- Token cost: 98,197 input · 0 output

## Community Hubs (Navigation)
- Tutarlılık ve Aday Testleri
- Pipeline ve Kanıt
- Ölçüm Geçmişi ve Open WebUI Teslimi
- Ölçüm ve Karşılaştırma Araçları
- Open WebUI Build ve RAG Ayarları
- Son Dayanak (Grounding)
- AST Aday Üretimi ve Maskeleme
- Ollama HTTP İstemcisi
- RAG Ölçümü (rag_eval)
- Ajan Akış Testleri
- Open WebUI Filter Testleri
- Sınırlılıklar
- Boyut ve Bağlam Sınırları

## God Nodes (most connected - your core abstractions)
1. `AnalysisError` - 39 edges
2. `make_chunks()` - 31 edges
3. `run_scan()` - 28 edges
4. `find_candidates()` - 25 edges
5. `check_evidence()` - 23 edges
6. `analyze()` - 19 edges
7. `_find_candidates()` - 19 edges
8. `verify()` - 18 edges
9. `chat_json()` - 17 edges
10. `match_findings()` - 15 edges

## Surprising Connections (you probably didn't know these)
- `zeroday_ast_filter Open WebUI Filter Function` --references--> `build_filter()`  [INFERRED]
  openwebui/INSTALL.md → build_openwebui.py
- `zeroday-guard.json Model Definition` --references--> `build_model()`  [INFERRED]
  openwebui/INSTALL.md → build_openwebui.py
- `Real Measurements Report (27 Oct 2026)` --references--> `match_findings()`  [INFERRED]
  evaluation_results/README.md → evaluate.py
- `Holdout Evaluation of Unseen Code` --references--> `match_findings()`  [INFERRED]
  tests/holdout/README.md → evaluate.py
- `v6 Deterministic Final Report Layer (replay)` --references--> `ground_findings()`  [INFERRED]
  evaluation_results/README.md → grounding.py

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Open WebUI v7 Delivery Stack** — projebilgisi_qwen25_3b, openwebui_install_bge_m3, openwebui_install_knowledge_base, openwebui_install_hybrid_search, openwebui_install_zeroday_ast_filter, openwebui_install_model_json, openwebui_model_system_prompt_zeroday_guard_prompt [EXTRACTED 1.00]
- **OWASP LLM Top 10 Hardening (v7)** — projebilgisi_llm01_boundary_tag, projebilgisi_llm02_sensitive_disclosure, projebilgisi_llm03_model_digest, projebilgisi_llm05_output_handling, projebilgisi_llm10_scan_budget [EXTRACTED 1.00]
- **Streamlit Two-Agent Scan Flow** — projebilgisi_ast_candidate_generation, projebilgisi_security_analyzer, projebilgisi_python_source_evidence, projebilgisi_security_verifier, projebilgisi_single_reanalysis_limit, projebilgisi_final_grounding_check [EXTRACTED 1.00]

## Communities (13 total, 2 thin omitted)

### Community 0 - "Tutarlılık ve Aday Testleri"
Cohesion: 0.07
Nodes (26): analyze(), analyze_candidates(), source_payload(), check_decision(), Verifier Label and Boolean Probes, deduplicate(), AnalysisError, chat_json() (+18 more)

### Community 1 - "Pipeline ve Kanıt"
Cohesion: 0.06
Nodes (18): check_evidence(), lines_match(), scan_budget(), ScanBudget, decode_source(), report_text(), run_scan(), Line-by-line Evidence Quote Matching (+10 more)

### Community 2 - "Ölçüm Geçmişi ve Open WebUI Teslimi"
Cohesion: 0.05
Nodes (42): CWE-94 vs CWE-95 Strict Metric Gap, Fresh Grounded Qwen v5 Measurement (40 files), Initial 40-file Measurement (1 TP / 19 FN), qwen2.5-coder:3b (measurement model), Real Measurements Report (27 Oct 2026), Candidate-based v3 Measurement, v4 Interim Measurement (31 strict FP), v6 Deterministic Final Report Layer (replay) (+34 more)

### Community 3 - "Ölçüm ve Karşılaştırma Araçları"
Cohesion: 0.10
Nodes (20): audit(), main(), compare(), enriched(), main(), calculate_metrics(), diagnose_row(), evaluate() (+12 more)

### Community 4 - "Open WebUI Build ve RAG Ayarları"
Cohesion: 0.05
Nodes (12): build_filter(), build_model(), main(), strip_module(), validate_ollama_url(), Ollama API Connection (host.docker.internal:11434), Offline Operation and Ollama URL Allowlist, AppTests (+4 more)

### Community 5 - "Son Dayanak (Grounding)"
Cohesion: 0.09
Nodes (13): ground_finding(), ground_findings(), visible_protection(), AST Candidate Generation, refinalize(), find_candidates(), CandidateTests, GroundingTests (+5 more)

### Community 6 - "AST Aday Üretimi ve Maskeleme"
Cohesion: 0.08
Nodes (23): LLM02 Sensitive Information Disclosure Mitigation, Hardcoded Secret Masking (ab***), _find_candidates(), add(), app_generated(), constant_keyword(), keyword(), owner() (+15 more)

### Community 7 - "Ollama HTTP İstemcisi"
Cohesion: 0.11
Nodes (10): check_model(), NoRedirect, request_json(), Model sha256 Digest Verification, LLM03 Supply Chain: Model Digest in Report, AnalyzerTests, ClientTests, finding() (+2 more)

### Community 8 - "RAG Ölçümü (rag_eval)"
Cohesion: 0.18
Nodes (15): Hybrid Search (BM25 + dense), chunk 1000/100, Top K 5, BM25, doc_rank(), embed(), load_chunks(), main(), metrics(), normalize() (+7 more)

### Community 9 - "Ajan Akış Testleri"
Cohesion: 0.24
Nodes (3): anchored_finding(), context_for(), ModelFlowTests

### Community 10 - "Open WebUI Filter Testleri"
Cohesion: 0.23
Nodes (3): FilterBehaviourTests, load_filter(), run_inlet()

## Knowledge Gaps
- **15 isolated node(s):** `Ollama API Connection (host.docker.internal:11434)`, `CPU Performance Tuning (num_ctx 4096, 15 candidates, 64 KB)`, `Single-file Static Analysis Limitations`, `Fresh Grounded Qwen v5 Measurement (40 files)`, `Candidate-based v3 Measurement` (+10 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 102 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **2 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AnalysisError` connect `Tutarlılık ve Aday Testleri` to `Pipeline ve Kanıt`, `Ölçüm ve Karşılaştırma Araçları`, `Open WebUI Build ve RAG Ayarları`, `Son Dayanak (Grounding)`, `AST Aday Üretimi ve Maskeleme`, `Ollama HTTP İstemcisi`, `RAG Ölçümü (rag_eval)`, `Ajan Akış Testleri`?**
  _High betweenness centrality (0.124) - this node is a cross-community bridge._
- **Are the 6 inferred relationships involving `AnalysisError` (e.g. with `evaluate()` and `_run_scan()`) actually correct?**
  _`AnalysisError` has 6 INFERRED edges - model-reasoned connections that need verification._
- **What connects `Ollama API Connection (host.docker.internal:11434)`, `CPU Performance Tuning (num_ctx 4096, 15 candidates, 64 KB)`, `Single-file Static Analysis Limitations` to the rest of the system?**
  _15 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Tutarlılık ve Aday Testleri` be split into smaller, more focused modules?**
  _Cohesion score 0.0711849957374254 - nodes in this community are weakly interconnected._
- **Why does `find_candidates()` connect `Son Dayanak (Grounding)` to `Tutarlılık ve Aday Testleri`, `Pipeline ve Kanıt`, `Ölçüm Geçmişi ve Open WebUI Teslimi`, `AST Aday Üretimi ve Maskeleme`, `Ajan Akış Testleri`?**
  _High betweenness centrality (0.089) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `run_scan()` (e.g. with `LLM10 Unbounded Consumption: Scan Budget (1800 s, 400 calls)` and `Single Re-analysis per Chunk`) actually correct?**
  _`run_scan()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Should `Pipeline ve Kanıt` be split into smaller, more focused modules?**
  _Cohesion score 0.05589225589225589 - nodes in this community are weakly interconnected._