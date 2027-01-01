# Zeroday Guard — Architectural Flowcharts

Interactive dependency graph: [graphify-out/graph.html](../graphify-out/graph.html) (v7, 454 nodes) ·
previous version: [graphify-out/before/graph.html](../graphify-out/before/graph.html) (v6, 294 nodes).

## 0. rag.zip — Embedding with Ollama and CLI (Ubuntu / WSL)

```mermaid
flowchart TD
    K[("knowledge/*.md - 46 documents")] --> S["Split by Markdown sections - chunk 1000, overlap 100"]
    S --> E["Ollama /api/embed - nomic-embed-text - search_document"]
    E --> IX[("index/zeroday-index.json - 161 chunks, 768 dimensions, model digest and KB SHA-256")]

    Q(["python3 zeroday_rag.py ask 'question'"]) --> X["Synonym expansion"]
    X --> QE["Ollama /api/embed - search_query"]
    QE --> D["Cosine similarity"]
    Q --> B["Turkish BM25 - 6-character stemming and synonyms"]

    IX --> D
    IX --> B
    D --> R["Weighted RRF - dense 1, BM25 3, top 3 sections"]
    B --> R
    R --> P["ZERODAY_KB sources and question"]

    CODE(["python3 zeroday_rag.py review kod.py"]) --> F["zeroday_ast_filter.Filter.inlet - Same filter as Open WebUI"]

    P --> L["qwen2.5:3b - /api/chat - temperature 0, seed 42"]
    F --> L
    L --> O(["Plain-text response and source list"])
```

## 1. Open WebUI Version (Course Submission)

```mermaid
flowchart TD
    U(["User: Python code or security question"]) --> F{"Zeroday AST Filter - Open WebUI Function inlet"}

    F -->|No Python code block| KQ["In-filter RAG - Turkish BM25 and synonyms - top 3 sections"]
    KQ --> QA["ZERODAY_KB and question-answering mode hint"]

    F -->|Code present| P["ast.parse - Code is not executed"]
    P --> C["risk_candidates - 17 categories including SQLi, command injection, SSRF, XXE, Zip Slip and JWT"]
    P --> I["LLM01 - Prompt injection detection"]

    C --> KC["CWE card routing - False positives, safe examples and remediation"]
    C --> M["Secret masking - LLM02"]

    I --> B["ZERODAY_KB and ZERODAY_AST_FACTS - Line, CWE, OWASP, AST rationale and response template"]
    KC --> B
    M --> B

    QA --> R["Open WebUI RAG - 46 documents - nomic-embed-text and BM25 hybrid retrieval, top 3"]
    B --> R

    R --> L["qwen2.5:3b - Ollama, CPU and system instructions"]
    L --> O(["Risky / Safe / Uncertain - CWE, remediation and sources"])
```

## 2. Streamlit Dual-Agent Security Scanning

```mermaid
flowchart TD
    A(["Upload .py file"]) --> V["validate_source - Size, encoding, ast.parse and MemoryError protection"]

    V --> CH["make_chunks - AST-bounded chunks with global line numbers"]
    V --> CA["find_candidates - AST candidates"]

    CH --> AN
    CA --> AN

    subgraph LOOP["Each chunk - Budget: 1800 seconds / 400 calls - LLM10"]
        AN["Security Analyzer - Risky, safe or uncertain"]
        CO["consistency.check_decision - Verify claimed protection against AST"]
        EV["check_evidence - Line-by-line source matching"]
        VE["Security Verifier - code_is_risky: true / false / null"]
        RE["Single re-evaluation"]

        AN --> CO
        CO --> EV
        EV --> VE
        VE -->|Uncertain or rejected| RE
        RE --> AN
    end

    VE --> GR["grounding - Match category to AST operation and reject constant queries or commands"]
    GR --> DD["deduplicate"]
    DD --> MS["mask_secrets - LLM02 and model digest - LLM03"]
    MS --> RP(["JSON / TXT report and Streamlit interface"])
```

## 3. Single Source to Generated Submission Files

```mermaid
flowchart LR
    T["taxonomy.py"] --> BLD
    S["source_context.py"] --> BLD
    RC["risk_candidates.py"] --> BLD
    KR["knowledge_retrieval.py"] --> BLD
    KB["openwebui/knowledge/*.md"] --> BLD
    FB["openwebui/src/filter_body.py"] --> BLD
    SP["openwebui/model/system-prompt.md"] --> BLD

    BLD["build_openwebui.py"] --> FO["openwebui/functions/zeroday_ast_filter.py"]
    BLD --> MO["openwebui/model/zeroday-guard.json"]

    FO -.-> TS["tests/test_openwebui.py"]
    MO -.-> TS

    FO --> ZIP
    MO --> ZIP
    KB --> ZIP
    CLI["openwebui/cli/zeroday_rag.py"] --> ZIP
    TU["openwebui/TUTORIAL.md"] --> ZIP

    ZIP["build_rag_zip.py"] --> RZ[("rag.zip")]
    RZ -.-> TS2["tests/test_rag_package.py"]
```
