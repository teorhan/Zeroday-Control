"""RAG bilgi tabanının geri getirme (retrieval) kalitesini çevrimdışı ölçer.

Open WebUI'nin varsayılan parçalama davranışını taklit eder (özyinelemeli karakter bölücü, chunk 1000 /
overlap 100) ve her soru için beklenen belgenin ilk k sonuçta gelip gelmediğini ölçer:
- bm25:   anahtar kelime araması (gömme modeli gerekmez)
- dense:  Ollama gömme modeli (ör. bge-m3) ile kosinüs benzerliği
- hybrid: ikisinin Reciprocal Rank Fusion birleşimi (Open WebUI "Hybrid Search" karşılığı)

Kullanım:
  python rag_eval.py --modes bm25
  python rag_eval.py --modes bm25 dense hybrid --embed-model bge-m3 --output evaluation_results/rag-eval-bge-m3.json
"""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import sys

import knowledge_retrieval
from ollama_client import AnalysisError, request_json

ROOT = Path(__file__).resolve().parent
KNOWLEDGE = ROOT / "openwebui" / "knowledge"
QUESTIONS = ROOT / "openwebui" / "rag_eval" / "questions.json"
SEPARATORS = ["\n\n", "\n", " ", ""]


def split_text(text, size, overlap, separators=SEPARATORS):
    """LangChain RecursiveCharacterTextSplitter'ın sade bir eşleniği (Open WebUI varsayılanı)."""
    if len(text) <= size:
        return [text] if text.strip() else []
    separator = next((s for s in separators if s == "" or s in text), "")
    pieces = list(text) if separator == "" else text.split(separator)
    rest = separators[separators.index(separator) + 1:] if separator in separators else [""]
    chunks, current = [], ""
    for piece in pieces:
        if len(piece) > size:
            if current.strip():
                chunks.append(current)
            current = ""
            chunks.extend(split_text(piece, size, overlap, rest))
            continue
        candidate = current + separator + piece if current else piece
        if len(candidate) <= size:
            current = candidate
        else:
            if current.strip():
                chunks.append(current)
            tail = current[-overlap:] if overlap else ""
            tail = tail[tail.find(separator) + len(separator):] if separator and separator in tail else tail
            current = (tail + separator + piece) if tail and len(tail + separator + piece) <= size else piece
    if current.strip():
        chunks.append(current)
    return chunks


def load_chunks(size, overlap):
    chunks = []
    for path in sorted(KNOWLEDGE.rglob("*.md")):
        doc = path.relative_to(KNOWLEDGE).as_posix()
        for index, text in enumerate(split_text(path.read_text(encoding="utf-8"), size, overlap)):
            chunks.append({"doc": doc, "index": index, "text": text})
    return chunks


def tokens(text):
    # Türkçe sondan eklemeli olduğu için kelimeler 6 karaktere kısaltılır (basit kök yaklaşımı).
    return [w[:6] for w in re.findall(r"[\w\-\.]+", text.casefold()) if len(w) > 1]


class BM25:
    def __init__(self, documents, k1=1.5, b=0.75):
        self.docs = [Counter(tokens(d)) for d in documents]
        self.lengths = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lengths) / max(1, len(self.lengths))
        frequency = Counter(term for d in self.docs for term in d)
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in frequency.items()}
        self.k1, self.b = k1, b

    def scores(self, query):
        terms = tokens(query)
        result = []
        for doc, length in zip(self.docs, self.lengths):
            score = 0.0
            for t in terms:
                if t in doc:
                    tf = doc[t]
                    score += self.idf[t] * tf * (self.k1 + 1) / (tf + self.k1 * (1 - self.b + self.b * length / self.avg))
            result.append(score)
        return result


def embed(texts, model, batch=16):
    vectors = []
    for start in range(0, len(texts), batch):
        result = request_json("/api/embed", {"model": model, "input": texts[start:start + batch]}, timeout=600)
        if not isinstance(result, dict) or not isinstance(result.get("embeddings"), list):
            raise AnalysisError("Ollama gömme yanıtı geçersiz. Model bir embedding modeli mi?")
        vectors.extend(result["embeddings"])
    return [normalize(v) for v in vectors]


def normalize(vector):
    norm = math.sqrt(sum(x * x for x in vector)) or 1.0
    return [x / norm for x in vector]


def ranking(scores):
    return sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)


def rrf(*rankings, k=60):
    fused = Counter()
    for order in rankings:
        for position, index in enumerate(order):
            fused[index] += 1 / (k + position + 1)
    return [i for i, _ in fused.most_common()]


def doc_rank(order, chunks, expected):
    seen = []
    for index in order:
        doc = chunks[index]["doc"]
        if doc not in seen:
            seen.append(doc)
        if doc == expected:
            return len(seen)
    return None


def metrics(ranks):
    n = len(ranks)
    return {f"hit@{k}": round(sum(1 for r in ranks if r and r <= k) / n, 3) for k in (1, 3, 5)} | {
        "mrr": round(sum(1 / r for r in ranks if r) / n, 3), "questions": n}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--modes", nargs="+", default=["filter", "bm25"], choices=["filter", "bm25", "dense", "hybrid"])
    parser.add_argument("--embed-model", default="bge-m3")
    parser.add_argument("--chunk-size", type=int, default=1000)
    parser.add_argument("--overlap", type=int, default=100)
    parser.add_argument("--questions", default=str(QUESTIONS))
    parser.add_argument("--output")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    questions = json.loads(Path(args.questions).read_text(encoding="utf-8"))["questions"]
    chunks = load_chunks(args.chunk_size, args.overlap)
    docs = {c["doc"] for c in chunks}
    missing = [q["expected"] for q in questions if q["expected"] not in docs]
    if missing:
        print("Soru setindeki beklenen belgeler bulunamadı: " + ", ".join(missing))
        return 2
    bm25 = BM25([c["text"] for c in chunks])
    chunk_vectors = None
    if {"dense", "hybrid"} & set(args.modes):
        print(f"{len(chunks)} parça '{args.embed_model}' ile gömülüyor (CPU'da birkaç dakika sürebilir)…")
        chunk_vectors = embed([c["text"] for c in chunks], args.embed_model)
        question_vectors = embed([q["q"] for q in questions], args.embed_model)

    # "filter": Open WebUI filtresine gömülen bölüm düzeyi, Türkçe uyumlu geri getirici (knowledge_retrieval).
    kb_index = knowledge_retrieval.Index({p.relative_to(KNOWLEDGE).as_posix(): p.read_text(encoding="utf-8")
                                          for p in sorted(KNOWLEDGE.rglob("*.md"))})
    section_chunks = [{"doc": s["doc"]} for s in kb_index.sections]
    rows, ranks = [], {m: [] for m in args.modes}
    for i, question in enumerate(questions):
        lexical = ranking(bm25.scores(question["q"]))
        orders = {"bm25": lexical}
        if "filter" in args.modes:
            row_rank = doc_rank(ranking(kb_index.scores(question["q"])), section_chunks, question["expected"])
            ranks["filter"].append(row_rank)
        if chunk_vectors is not None:
            dense = ranking([sum(a * b for a, b in zip(question_vectors[i], v)) for v in chunk_vectors])
            orders["dense"] = dense
            orders["hybrid"] = rrf(lexical, dense)
        row = {"q": question["q"], "expected": question["expected"]}
        if "filter" in args.modes:
            row["filter"] = {"rank": row_rank, "top3": [s["doc"] for s in kb_index.search(question["q"], k=3)]}
        for mode in [m for m in args.modes if m != "filter"]:
            rank = doc_rank(orders[mode], chunks, question["expected"])
            ranks[mode].append(rank)
            row[mode] = {"rank": rank, "top3": [chunks[j]["doc"] for j in orders[mode][:3]]}
        rows.append(row)

    summary = {mode: metrics(values) for mode, values in ranks.items()}
    report = {"created_at": datetime.now(timezone.utc).isoformat(), "embed_model": args.embed_model if chunk_vectors else None,
              "chunk_size": args.chunk_size, "overlap": args.overlap, "documents": len(docs), "chunks": len(chunks),
              "summary": summary, "rows": rows}
    print(f"{len(docs)} belge, {len(chunks)} parça, {len(questions)} soru")
    for mode, values in summary.items():
        print(f"  {mode:7s} " + "  ".join(f"{k}={v}" for k, v in values.items() if k != "questions"))
    misses = [(r["q"], r["expected"], {m: r[m]["rank"] for m in args.modes}) for r in rows
              if any(not r[m]["rank"] or r[m]["rank"] > 3 for m in args.modes)]
    for q, expected, r in misses:
        print(f"  zayıf: {r} {expected} ← {q[:70]}")
    if args.output:
        out = Path(args.output)
        if out.exists() and not args.overwrite:
            print(f"{out} zaten var; yeni ad seçin veya --overwrite kullanın.")
            return 2
        out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        lines = [f"# RAG geri getirme ölçümü — {report['created_at'][:10]}", "",
                 f"Belge: {len(docs)} · Parça: {len(chunks)} (chunk {args.chunk_size}/{args.overlap}) · Soru: {len(questions)}"
                 + (f" · Gömme: `{args.embed_model}`" if chunk_vectors else ""), "",
                 "| Kip | hit@1 | hit@3 | hit@5 | MRR |", "| --- | ---: | ---: | ---: | ---: |"]
        lines += [f"| {m} | {v['hit@1']} | {v['hit@3']} | {v['hit@5']} | {v['mrr']} |" for m, v in summary.items()]
        lines += ["", "Belge düzeyinde ölçülür: beklenen belgenin herhangi bir parçası ilk k farklı belge içinde mi?"]
        out.with_suffix(".md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Yazıldı: {out} ve {out.with_suffix('.md')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
