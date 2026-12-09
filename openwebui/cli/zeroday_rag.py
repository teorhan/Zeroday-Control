#!/usr/bin/env python3
"""Zeroday Guard RAG — Ollama ile gömme (embedding) + hybrid arama + qwen2.5:3b.

Yalnız Python standart kütüphanesi kullanır (pip kurulumu yok). Ubuntu / WSL / Windows'ta çalışır.

  python3 zeroday_rag.py index               bilgi tabanını parçalar, Ollama ile gömer, index/ altına yazar
  python3 zeroday_rag.py search "soru"       yalnız geri getirme (LLM çağrılmaz): hangi parçalar bulundu?
  python3 zeroday_rag.py ask "soru"          RAG: ilgili parçaları getir + qwen2.5:3b ile yanıtla
  python3 zeroday_rag.py review kod.py       AST ön analizi + CWE kartı + qwen2.5:3b ile kod incelemesi
  python3 zeroday_rag.py eval                soru setlerinde hit@k ölçümü (dense / bm25 / hybrid)

Güvenlik: incelenen kod asla çalıştırılmaz (yalnız ast.parse). Ağ bağlantısı yalnız yerel veya özel ağdaki
Ollama sunucusuna kurulur; proxy ve yönlendirme (redirect) izlenmez.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

HERE = Path(__file__).resolve().parent


def locate(*relative):
    """Dosyayı önce zip düzeninde (rag/), sonra depo düzeninde (openwebui/cli/) arar."""
    for rel in relative:
        path = (HERE / rel).resolve()
        if path.exists():
            return path
    raise SystemExit("Bulunamadı: " + " veya ".join(relative))


sys.path.insert(0, str(locate("zeroday_ast_filter.py", "../functions/zeroday_ast_filter.py").parent))
import zeroday_ast_filter as engine  # noqa: E402  AST motoru + Türkçe BM25 + filtre (Open WebUI ile aynı dosya)

DEFAULT_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_EMBED = "nomic-embed-text"
NAMED_HOSTS = {"localhost", "host.docker.internal", "ollama"}
INDEX_VERSION = 1
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x9b]")  # ANSI kaçış dizileri dahil terminal kontrol karakterleri


# ---------------------------------------------------------------- Ollama bağlantısı
def validate_url(value):
    """Ollama adresini yerel ana makine veya özel ağ IP'siyle sınırlar (kaynak kod dışarı gönderilmez).

    WSL'nin NAT kipinde Windows'taki Ollama 172.x gibi özel bir adresten görünür; bu yüzden yalnız IP
    *sabiti* olan özel adreslere izin verilir. Ad çözümleme yapılmaz (DNS rebinding yok); bağlantı-yerel
    169.254.0.0/16 (bulut metadata servisi) ve 0.0.0.0 reddedilir.
    """
    text = value.strip()
    if "://" not in text:
        text = "http://" + text
    parts = urlsplit(text)
    host = parts.hostname or ""
    try:
        address = ipaddress.ip_address(host)
        if address.version == 6 and address.ipv4_mapped:  # ::ffff:169.254.169.254 → 169.254.169.254
            address = address.ipv4_mapped
        if address.version == 6:
            # IPv6'da yalnız ::1 ve yerel ağ (fc00::/7); IPv4-uyumlu, 6to4, Teredo vb. gömülü adresler reddedilir.
            allowed = address.is_loopback or address in ipaddress.ip_network("fc00::/7")
        else:
            allowed = ((address.is_private or address.is_loopback) and not address.is_link_local
                       and not address.is_unspecified and not address.is_multicast)
        host = str(address)  # bağlantı doğrulanan (normalize edilmiş) adrese kurulur
    except ValueError:
        allowed = host in NAMED_HOSTS
    try:
        port = parts.port or 11434
    except ValueError:
        allowed = False
    if (parts.scheme != "http" or not allowed or parts.username or parts.password or parts.query
            or parts.fragment or parts.path not in ("", "/")):
        raise SystemExit(f"Geçersiz Ollama adresi: {value!r}. Yalnız http://localhost, host.docker.internal, "
                         "ollama veya özel ağ IP'si (ör. http://172.20.112.1:11434) kabul edilir.")
    return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = build_opener(ProxyHandler({}), _NoRedirect)


def _request(url, path, payload=None, timeout=300):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(url + path, data=data, headers={"Content-Type": "application/json"},
                      method="GET" if data is None else "POST")
    try:
        return _OPENER.open(request, timeout=timeout)
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        raise SystemExit(f"Ollama hatası {exc.code} ({path}): {detail}")
    except (URLError, OSError) as exc:
        raise SystemExit(f"Ollama'ya bağlanılamadı: {url} ({exc}). 'ollama serve' çalışıyor mu? "
                         "WSL'den Windows'taki Ollama'ya bağlanıyorsanız TUTORIAL.md › Sorun giderme.")


def http_json(url, path, payload=None, timeout=300):
    with _request(url, path, payload, timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def model_digest(url, name):
    models = http_json(url, "/api/tags", timeout=15).get("models", [])
    wanted = {name, name + ":latest"}
    found = next((m for m in models if m.get("name") in wanted or m.get("model") in wanted), None)
    if not found:
        raise SystemExit(f"'{name}' modeli {url} adresindeki Ollama'da yok. Çalıştırın: ollama pull {name}")
    return found.get("digest", "")


def prefixes(embed_model):
    # nomic-embed-text görev öneki ister: belgeler "search_document:", sorgular "search_query:" ile gömülür.
    return ("search_document: ", "search_query: ") if "nomic" in embed_model else ("", "")


def embed(url, model, texts, prefix="", batch=16, progress=False):
    vectors = []
    for start in range(0, len(texts), batch):
        result = http_json(url, "/api/embed", {"model": model, "input": [prefix + t for t in texts[start:start + batch]]})
        if not isinstance(result.get("embeddings"), list):
            raise SystemExit("Geçersiz gömme yanıtı. --embed-model bir embedding modeli olmalı (ör. nomic-embed-text).")
        vectors.extend(engine.normalize(v) for v in result["embeddings"])
        if progress:
            print(f"\r  gömülen parça: {len(vectors)}/{len(texts)}", end="", flush=True)
    if progress:
        print()
    return vectors


def clean(text):
    """LLM05: model çıktısı terminale düz metin olarak yazılır; kaçış dizileri temizlenir."""
    return CONTROL.sub("", text)


def chat(url, model, system, user, num_ctx, num_predict, timeout):
    payload = {"model": model, "stream": True, "messages": [{"role": "system", "content": system},
                                                           {"role": "user", "content": user}],
               # Sıcaklık 0 + sabit tohum: aynı soru aynı yanıtı verir, rehberdeki örnek çıktılar tekrarlanabilir.
               "options": {"temperature": 0, "seed": 42, "top_p": 0.9, "num_ctx": num_ctx,
                           "num_predict": num_predict, "repeat_penalty": 1.1}}
    started, stats, parts = time.time(), {}, []
    with _request(url, "/api/chat", payload, timeout) as response:
        for line in response:
            if not line.strip():
                continue
            event = json.loads(line.decode("utf-8"))
            if "error" in event:
                raise SystemExit("Ollama hatası: " + str(event["error"]))
            piece = clean(event.get("message", {}).get("content", ""))
            parts.append(piece)
            print(piece, end="", flush=True)
            if event.get("done"):
                stats = event
    seconds = time.time() - started
    print(f"\n\n[{model} · {seconds:.1f} sn · {stats.get('eval_count', '?')} çıktı token]")
    return "".join(parts)


# ---------------------------------------------------------------- bilgi tabanı ve indeks
def knowledge_documents(folder):
    return {p.relative_to(folder).as_posix(): p.read_text(encoding="utf-8").replace("\r\n", "\n")
            for p in sorted(folder.rglob("*.md"))}


def fingerprint(documents):
    digest = hashlib.sha256()
    for name, text in sorted(documents.items()):
        digest.update(name.encode("utf-8") + b"\0" + text.encode("utf-8") + b"\0")
    return digest.hexdigest()


def make_chunks(documents, size, overlap):
    """Önce ## başlıklarına göre bölüm, bölüm uzunsa özyinelemeli bölücüyle parça (Open WebUI'nin Markdown başlık
    bölücüsü + chunk 1000/100 davranışı). Her parça belge ve bölüm başlığını taşır: "Güvensiz örnek" ile
    "Güvenli örnek" aynı parçaya karışmaz, model hangi bölümü okuduğunu bilir."""
    chunks = []
    for name, text in sorted(documents.items()):
        keywords = next((line for line in text.splitlines() if line.startswith("Anahtar kelimeler:")), "")
        number = 0
        for section in engine.split_sections(name, text):
            for piece in engine.split_text(section["text"], size, overlap):
                # Aranan metin = belge başlığı + anahtar kelimeler (TR/EN) + parça; modele yalnız parça gider.
                chunks.append({"doc": name, "chunk": number, "heading": section["heading"], "text": piece,
                               "search_text": f"{section['title']}\n{keywords}\n{piece}"})
                number += 1
    return chunks


def default_index():
    return HERE / "index" / "zeroday-index.json"


def load_index(path, documents):
    if not path.exists():
        raise SystemExit(f"İndeks yok: {path}. Önce çalıştırın: python3 zeroday_rag.py index")
    index = json.loads(path.read_text(encoding="utf-8"))
    if index.get("version") != INDEX_VERSION:
        raise SystemExit("İndeks sürümü eski. Yeniden oluşturun: python3 zeroday_rag.py index")
    if index.get("knowledge_sha256") != fingerprint(documents):
        print("Uyarı: knowledge/ indeks oluşturulduktan sonra değişmiş. Güncellemek için: "
              "python3 zeroday_rag.py index", file=sys.stderr)
    return index


class Retriever:
    """Dense (Ollama gömme, kosinüs) + Türkçe uyumlu BM25, ağırlıklı Reciprocal Rank Fusion ile birleşir.

    BM25 ağırlığı 3'tür: nomic-embed-text İngilizce ağırlıklı olduğundan Türkçe sorularda anahtar kelime
    eşleşmesi daha güvenilirdir. Ağırlık yalnız geliştirme soru setinde (questions.json) seçildi.
    """

    BM25_WEIGHT = 3

    def __init__(self, index):
        self.index = index
        self.chunks = index["chunks"]
        self.vectors = [c["vector"] for c in self.chunks]
        self.bm25 = engine.BM25([c["search_text"] for c in self.chunks])

    def orders(self, query, query_vector):
        dense_scores = [sum(a * b for a, b in zip(query_vector, v)) for v in self.vectors]
        lexical_scores = self.bm25.scores(query)
        dense = engine.ranking(dense_scores)
        lexical = [i for i in engine.ranking(lexical_scores) if lexical_scores[i] > 0]
        hybrid = engine.rrf(dense, lexical, weights=(1, self.BM25_WEIGHT))
        return {"dense": dense, "bm25": lexical, "hybrid": hybrid}, dense_scores

    def query_vectors(self, url, queries):
        _, query_prefix = prefixes(self.index["embed_model"])
        return embed(url, self.index["embed_model"], [engine.expand_query(q) for q in queries], query_prefix)

    def select(self, order, k, max_per_doc=2):
        chosen, per_doc = [], {}
        for i in order:
            doc = self.chunks[i]["doc"]
            if per_doc.get(doc, 0) >= max_per_doc:
                continue
            per_doc[doc] = per_doc.get(doc, 0) + 1
            chosen.append(i)
            if len(chosen) == k:
                break
        return chosen

    def search(self, url, query, k=3, mode="hybrid"):
        orders, dense_scores = self.orders(query, self.query_vectors(url, [query])[0])
        return [dict(self.chunks[i], score=round(dense_scores[i], 3)) for i in self.select(orders[mode], k)]


# ---------------------------------------------------------------- komutlar
def cmd_index(args, documents):
    url = validate_url(args.ollama_url)
    digest = model_digest(url, args.embed_model)
    chunks = make_chunks(documents, args.chunk_size, args.overlap)
    print(f"{len(documents)} belge → {len(chunks)} parça (## bölümleri; uzun bölümde chunk {args.chunk_size} / "
          f"overlap {args.overlap})")
    print(f"Gömme modeli: {args.embed_model} (digest {digest[:12]}) · Ollama: {url}")
    started = time.time()
    doc_prefix, _ = prefixes(args.embed_model)
    vectors = embed(url, args.embed_model, [c["search_text"] for c in chunks], doc_prefix, progress=True)
    for chunk, vector in zip(chunks, vectors):
        chunk["vector"] = [round(x, 6) for x in vector]
    index = {"version": INDEX_VERSION, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "embed_model": args.embed_model, "embed_digest": digest, "dimensions": len(vectors[0]),
             "chunk_size": args.chunk_size, "overlap": args.overlap,
             "knowledge_sha256": fingerprint(documents), "chunks": chunks}
    path = Path(args.index)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(index, ensure_ascii=False), encoding="utf-8")
    print(f"Vektör boyutu: {len(vectors[0])} · süre: {time.time() - started:.1f} sn")
    print(f"Yazıldı: {path} ({path.stat().st_size // 1024} KB)")
    return 0


def show_sources(hits):
    print("Bulunan kaynaklar (Ollama gömme + BM25, hybrid):")
    for rank, hit in enumerate(hits, 1):
        print(f"  {rank}. {hit['doc']} › {hit['heading']} (kosinüs {hit['score']})")


def cmd_search(args, documents):
    url = validate_url(args.ollama_url)
    retriever = Retriever(load_index(Path(args.index), documents))
    hits = retriever.search(url, args.question, args.top_k, args.mode)
    show_sources(hits)
    for hit in hits:
        print(f"\n--- {hit['doc']} ---\n{hit['text'][:400]}…")
    return 0


def cmd_ask(args, documents):
    url = validate_url(args.ollama_url)
    retriever = Retriever(load_index(Path(args.index), documents))
    model_digest(url, args.model)
    hits = retriever.search(url, args.question, args.top_k, "hybrid")
    show_sources(hits)
    prompt = engine.qa_message(args.question, hits, args.max_chars)
    if args.show_prompt:
        print("\n===== MODELE GİDEN KULLANICI MESAJI =====\n" + prompt + "\n=========================================")
    print()
    chat(url, args.model, system_prompt(), prompt, args.num_ctx, args.num_predict, args.timeout)
    return 0


def cmd_review(args, documents):
    url = validate_url(args.ollama_url)
    source_path = Path(args.file)
    source = source_path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    model_digest(url, args.model)
    # Open WebUI'deki filtrenin motoru çalışır: AST adayları + kategori → CWE kartı + LLM01 uyarısı + maskeleme.
    # Fark: 3B model tek mesajda birden çok adaya güvenilir karar veremediği için adaylar varsayılan olarak
    # tek tek sorulur (--batch-size 1; ölçüm: engine.review_messages belgesi).
    text = f"Bu Python kodunu güvenlik açısından incele ({source_path.name}):\n```python\n{source}\n```"
    messages, count = engine.review_messages(text, source, args.batch_size, args.max_candidates,
                                             knowledge=True, max_knowledge_chars=args.max_chars)
    description = f"AST ön analizi: {count} inceleme adayı bulundu (kod çalıştırılmadı)."
    injections = engine.instruction_like_comments(source)
    if injections:
        description += (" ⚠️ OWASP LLM01: satır " + ", ".join(str(i["satir"]) for i in injections)
                        + " incelemeyi yönlendirmeye çalışıyor; dikkate alınmadı.")
    if len(messages) > 1:
        description += f" Adaylar {len(messages)} grupta ({args.batch_size}'er) incelenecek."
    print("Durum:", description)
    cards = sorted({doc for m in messages for doc in re.findall(r'<kaynak belge="([^"]+)">', m)})
    print("CWE kartları (AST kategorisinden):", ", ".join(cards) or "yok")
    answers = []
    for number, prompt in enumerate(messages, 1):
        if args.show_prompt:
            print("\n===== MODELE GİDEN KULLANICI MESAJI =====\n" + prompt + "\n=========================================")
        if len(messages) > 1:
            print(f"\n----- Grup {number}/{len(messages)} -----")
        print()
        answers.append(chat(url, args.model, system_prompt(), prompt, args.num_ctx, args.num_predict, args.timeout))
    if len(messages) > 1:
        print("\n" + verdict_summary("\n".join(answers)))
    return 0


def verdict_summary(answer):
    """Gruplu incelemenin sonunda deterministik özet: model kararlarını sayar (modelden yeni metin istenmez)."""
    verdicts = re.findall(r"^\**Karar:?\**:?\s*\**\s*(Risk|Güvenli|Belirsiz)\b", answer, re.M | re.I)
    counts = {name: sum(v.lower() == name.lower() for v in verdicts) for name in ("Risk", "Güvenli", "Belirsiz")}
    return ("Özet: " + ", ".join(f"{n} {c}" for n, c in counts.items()) + f" (toplam {len(verdicts)} karar). "
            "Statik analizdir; insan incelemesi gerekir.")


def doc_rank(order, chunks, expected):
    seen = []
    for i in order:
        doc = chunks[i]["doc"]
        if doc not in seen:
            seen.append(doc)
        if doc == expected:
            return len(seen)
    return None


def metrics(ranks):
    n = max(1, len(ranks))
    result = {f"hit@{k}": round(sum(1 for r in ranks if r and r <= k) / n, 3) for k in (1, 3, 5)}
    result["mrr"] = round(sum(1 / r for r in ranks if r) / n, 3)
    return result


def cmd_eval(args, documents):
    url = validate_url(args.ollama_url)
    index = load_index(Path(args.index), documents)
    retriever = Retriever(index)
    sections = engine.Index(documents)
    sets = args.questions or [str(locate("eval/questions.json", "../rag_eval/questions.json")),
                              str(locate("eval/questions_holdout.json", "../rag_eval/questions_holdout.json"))]
    report = {"embed_model": index["embed_model"], "embed_digest": index["embed_digest"],
              "chunks": len(retriever.chunks), "sets": {}}
    print(f"Gömme: {index['embed_model']} · {len(retriever.chunks)} parça · belge düzeyinde hit@k")
    print(f"{'set':<24}{'kip':<8}{'hit@1':>7}{'hit@3':>7}{'hit@5':>7}{'MRR':>7}")
    for path in sets:
        questions = json.loads(Path(path).read_text(encoding="utf-8"))["questions"]
        vectors = retriever.query_vectors(url, [q["q"] for q in questions])
        ranks = {"dense": [], "bm25": [], "hybrid": [], "filtre": []}
        for question, vector in zip(questions, vectors):
            orders, _ = retriever.orders(question["q"], vector)
            for mode, order in orders.items():
                ranks[mode].append(doc_rank(order, retriever.chunks, question["expected"]))
            ranks["filtre"].append(doc_rank(engine.ranking(sections.scores(question["q"])), sections.sections,
                                            question["expected"]))
        summary = {mode: metrics(values) for mode, values in ranks.items()}
        report["sets"][Path(path).name] = {"questions": len(questions), "summary": summary}
        for mode, values in summary.items():
            print(f"{Path(path).stem + f' ({len(questions)})':<24}{mode:<8}{values['hit@1']:>7}{values['hit@3']:>7}"
                  f"{values['hit@5']:>7}{values['mrr']:>7}")
    print("dense = yalnız Ollama gömmesi (eş anlamlı genişletmeli sorgu) · bm25 = Türkçe uyumlu anahtar kelime · "
          "hybrid = ağırlıklı RRF (ask varsayılanı) · filtre = Open WebUI filtresinin bölüm düzeyi araması")
    if args.output:
        Path(args.output).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print("Yazıldı:", args.output)
    return 0


def system_prompt():
    return locate("model/system-prompt.md", "../model/system-prompt.md").read_text(encoding="utf-8").strip()


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_URL", DEFAULT_URL),
                        help="Ollama adresi (varsayılan: $OLLAMA_URL veya http://localhost:11434)")
    parser.add_argument("--embed-model", default=DEFAULT_EMBED)
    parser.add_argument("--index", default=str(default_index()))
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("index", help="bilgi tabanını göm ve indeksi yaz")
    p.add_argument("--chunk-size", type=int, default=1000)
    p.add_argument("--overlap", type=int, default=100)
    p = sub.add_parser("search", help="yalnız geri getirme (LLM yok)")
    p.add_argument("question")
    p.add_argument("--top-k", type=int, default=3)
    p.add_argument("--mode", choices=["hybrid", "dense", "bm25"], default="hybrid")
    for name, target, help_text in (("ask", "question", "RAG ile soru sor"), ("review", "file", "Python dosyasını incele")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument(target)
        p.add_argument("--model", default=DEFAULT_MODEL)
        p.add_argument("--top-k", type=int, default=3)
        p.add_argument("--max-chars", type=int, default=3500)
        p.add_argument("--num-ctx", type=int, default=8192)
        p.add_argument("--num-predict", type=int, default=1536)
        p.add_argument("--timeout", type=int, default=600)
        p.add_argument("--show-prompt", action="store_true", help="modele giden zenginleştirilmiş mesajı da yazdır")
        if name == "review":
            p.add_argument("--batch-size", type=int, default=1,
                           help="modele tek seferde sorulacak aday sayısı (0: hepsi tek mesajda)")
            p.add_argument("--max-candidates", type=int, default=30, help="incelenecek en fazla aday sayısı")
    p = sub.add_parser("eval", help="geri getirme kalitesini ölç")
    p.add_argument("--questions", nargs="*")
    p.add_argument("--output")
    return parser


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    documents = knowledge_documents(locate("knowledge", "../knowledge"))
    commands = {"index": cmd_index, "search": cmd_search, "ask": cmd_ask, "review": cmd_review, "eval": cmd_eval}
    try:
        return commands[args.command](args, documents)
    except BrokenPipeError:  # çıktı `| head` ile kesildi
        sys.stdout = open(os.devnull, "w")
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
