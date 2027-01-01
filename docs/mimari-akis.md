# Zeroday Guard — Architectural Flowcharts

Interactive dependency graph: [graphify-out/graph.html](../graphify-out/graph.html) (v7, 454 nodes) ·
previous version: [graphify-out/before/graph.html](../graphify-out/before/graph.html) (v6, 294 nodes).

## 0. rag.zip — Embedding with Ollama and CLI (Ubuntu / WSL)

```mermaid
flowchart TD
    K[("knowledge/*.md<br/>46 documents")] --> S["Split by ## sections<br/>long sections: chunk 1000 / overlap 100"]
    S --> E["Ollama /api/embed<br/>nomic-embed-text · search_document:"]
    E --> IX[("index/zeroday-index.json<br/>161 chunks × 768 dimensions<br/>+ model digest + knowledge base SHA-256")]
    Q([python3 zeroday_rag.py ask &quot;question&quot;]) --> X["Synonym expansion<br/>şifre → parola, password"]
    X --> QE["Ollama /api/embed<br/>search_query:"]
    QE --> D["Cosine similarity (dense)"]
    Q --> B["Turkish BM25<br/>6-character stemming + synonyms"]
    IX --> D
    IX --> B
    D --> R["Weighted RRF<br/>dense 1 · BM25 3 → top 3 sections"]
    B --> R
    R --> P["[ZERODAY_KB] sources → Question (at the end)"]
    CODE([python3 zeroday_rag.py review kod.py]) --> F["zeroday_ast_filter.Filter.inlet<br/>Same filter as Open WebUI"]
    P --> L["qwen2.5:3b · /api/chat<br/>temperature 0 · seed 42"]
    F --> L
    L --> O([Plain-text response + source list])
```

## 1. Open WebUI Version (Course Submission)

```mermaid
flowchart TD
    U([User: Python code or security question]) --> F{"Zeroday AST Filter<br/>(Open WebUI Function, inlet)"}
    F -- "No Python code block" --> KQ["In-filter RAG: Turkish-compatible BM25<br/>+ synonyms → top 3 relevant sections"]
    KQ --> QA["[ZERODAY_KB] + question-answering mode hint"]
    F -- "Code present" --> P["ast.parse — code is NOT EXECUTED"]
    P --> C["risk_candidates: 17 categories<br/>SQLi, command injection, code injection, SSRF, XXE, Zip Slip, JWT..."]
    P --> I["LLM01 detection:<br/>Comments attempting to manipulate the AI"]
    C --> KC["Category → CWE card routing<br/>(False positive · Safe example · Remediation)"]
    C --> M["Secret masking (LLM02)"]
    I --> B
    KC --> B
    M --> B["[ZERODAY_KB] + [ZERODAY_AST_FACTS]<br/>line · CWE · OWASP · AST rationale · response template"]
    QA --> R
    B --> R["Open WebUI RAG: 46 documents<br/>Ollama embeddings (nomic-embed-text) + BM25 hybrid, top-3"]
    R --> L["qwen2.5:3b (Ollama, CPU)<br/>+ system instructions (2 modes)"]
    L --> O([Response: Risky / Safe / Uncertain + CWE + remediation + sources])
```

## 2. Streamlit Dual-Agent Security Scanning

```mermaid
flowchart TD
    A([Upload .py file]) --> V["validate_source<br/>size · encoding · ast.parse · MemoryError protection"]
    V --> CH["make_chunks: AST-bounded chunks<br/>global line numbers preserved"]
    V --> CA["find_candidates: AST candidates"]
    CH --> LOOP
    CA --> LOOP
    subgraph LOOP ["Each chunk (budget: 1800 sec / 400 calls — LLM10)"]
        AN["Security Analyzer<br/>risk/safe/uncertain per candidate"] --> CO["consistency.check_decision<br/>claimed protection verified against AST (LLM01)"]
        CO --> EV["check_evidence<br/>line-by-line source matching"]
        EV --> VE["Security Verifier<br/>code_is_risky: true/false/null"]
        VE -- "uncertain / rejected" --> RE["Single re-evaluation"]
        RE --> AN
    end
    LOOP --> GR["grounding: category ↔ AST operation<br/>constant query/command → rejection"]
    GR --> DD["deduplicate"]
    DD --> MS["mask_secrets (LLM02) · model digest (LLM03)"]
    MS --> RP([JSON / TXT report + Streamlit interface])
```

## 3. Single Source → Generated Submission Files

```mermaid
flowchart LR
    T[taxonomy.py] --> BLD
    S[source_context.py] --> BLD
    RC[risk_candidates.py] --> BLD
    KR[knowledge_retrieval.py] --> BLD
    KB[openwebui/knowledge/*.md] --> BLD
    FB[openwebui/src/filter_body.py] --> BLD
    SP[openwebui/model/system-prompt.md] --> BLD
    BLD{{build_openwebui.py}} --> FO[openwebui/functions/zeroday_ast_filter.py]
    BLD --> MO[openwebui/model/zeroday-guard.json]
    FO -. "test: synchronized + no exec/network access" .-> TS[(tests/test_openwebui.py)]
    MO -.-> TS
    FO --> ZIP{{build_rag_zip.py}}
    MO --> ZIP
    KB --> ZIP
    CLI[openwebui/cli/zeroday_rag.py] --> ZIP
    TU[openwebui/TUTORIAL.md] --> ZIP
    ZIP --> RZ[(rag.zip)]
    RZ -. "test: synchronized content, 46 documents, no local paths/secrets" .-> TS2[(tests/test_rag_package.py)]
```
