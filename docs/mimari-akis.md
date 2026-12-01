# Zeroday Guard — Mimari Akış Şeması

Etkileşimli bağımlılık grafiği: [graphify-out/graph.html](../graphify-out/graph.html) (v7, 454 düğüm) ·
önceki sürüm: [graphify-out/before/graph.html](../graphify-out/before/graph.html) (v6, 294 düğüm).

## 1. Open WebUI teslimi (ders teslimi)

```mermaid
flowchart TD
    U([Kullanıcı: Python kodu veya güvenlik sorusu]) --> F{"Zeroday AST Filtresi<br/>(Open WebUI Function, inlet)"}
    F -- "```python``` bloğu yok" --> KQ["Filtre içi RAG: Türkçe uyumlu BM25<br/>+ eş anlamlılar → en ilgili 3 bölüm"]
    KQ --> QA["[ZERODAY_KB] + soru-cevap kipi ipucu"]
    F -- "kod var" --> P["ast.parse — kod ÇALIŞTIRILMAZ"]
    P --> C["risk_candidates: 17 kategori<br/>SQLi, komut, kod, SSRF, XXE, Zip Slip, JWT..."]
    P --> I["LLM01 tespiti:<br/>AI'yı yönlendiren yorumlar"]
    C --> KC["Kategori → CWE kartı yönlendirme<br/>(Yanlış alarm · Güvenli örnek · Düzeltme)"]
    C --> M["Gizli değer maskeleme (LLM02)"]
    I --> B
    KC --> B
    M --> B["[ZERODAY_KB] + [ZERODAY_AST_FACTS]<br/>satır · CWE · OWASP · AST gerekçesi · yanıt iskeleti"]
    QA --> R
    B --> R["Open WebUI RAG: 46 belge<br/>varsayılan gömme (MiniLM) + BM25 hybrid, top-3"]
    R --> L["qwen2.5:3b (Ollama, CPU)<br/>+ sistem talimatı (2 kip)"]
    L --> O([Yanıt: Risk / Güvenli / Belirsiz + CWE + düzeltme + kaynak])
```

## 2. Streamlit iki ajanlı tarama

```mermaid
flowchart TD
    A([.py yükle]) --> V["validate_source<br/>boyut · encoding · ast.parse · MemoryError koruması"]
    V --> CH["make_chunks: AST sınırlı parçalar<br/>global satır numarası korunur"]
    V --> CA["find_candidates: AST adayları"]
    CH --> LOOP
    CA --> LOOP
    subgraph LOOP ["Her parça (bütçe: 1800 sn / 400 çağrı — LLM10)"]
        AN["Security Analyzer<br/>aday başına risk/safe/uncertain"] --> CO["consistency.check_decision<br/>koruma iddiası AST ile doğrulanır (LLM01)"]
        CO --> EV["check_evidence<br/>satır satır kaynak eşleşmesi"]
        EV --> VE["Security Verifier<br/>code_is_risky: true/false/null"]
        VE -- "belirsiz / ret" --> RE["Tek yeniden inceleme"]
        RE --> AN
    end
    LOOP --> GR["grounding: kategori ↔ AST işlemi<br/>sabit sorgu/komut → ret"]
    GR --> DD["deduplicate"]
    DD --> MS["mask_secrets (LLM02) · model digest (LLM03)"]
    MS --> RP([JSON / TXT rapor + Streamlit görünümü])
```

## 3. Tek kaynak → üretilen teslim dosyaları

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
    FO -. "test: senkron + exec/ağ yok" .-> TS[(tests/test_openwebui.py)]
    MO -.-> TS
```
