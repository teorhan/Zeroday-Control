"""Ek bağımlılık olmadan, yalnızca localhost üzerinde Ollama iletişimi."""

from contextlib import contextmanager
from contextvars import ContextVar
import json
import socket
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import config


class AnalysisError(Exception):
    """Kullanıcıya gösterilebilecek analiz hatası."""

    def __init__(self, message, raw_response=None):
        super().__init__(message)
        self.raw_response = raw_response


class ScanBudget:
    """OWASP LLM10: tek taramanın toplam süre ve model çağrısı tüketimini sınırlar."""

    def __init__(self, seconds=None, calls=None, clock=time.monotonic):
        self.clock = clock
        self.deadline = clock() + (config.MAX_SCAN_SECONDS if seconds is None else seconds)
        self.remaining_calls = config.MAX_LLM_CALLS if calls is None else calls
        self.used_calls = 0
        self.exhausted = False

    def take(self):
        remaining = self.deadline - self.clock()
        if remaining <= 0 or self.remaining_calls <= 0:
            self.exhausted = True
            raise AnalysisError("Tarama süre/çağrı bütçesi doldu; kalan parçalar analiz edilmedi. "
                                "Sonuç eksiktir, güvenli kabul edilemez.")
        self.remaining_calls -= 1
        self.used_calls += 1
        return remaining


_BUDGET = ContextVar("scan_budget", default=None)


@contextmanager
def scan_budget(budget=None):
    budget = budget or ScanBudget()
    token = _BUDGET.set(budget)
    try:
        yield budget
    finally:
        _BUDGET.reset(token)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AnalysisError("Ollama yönlendirmesi güvenlik nedeniyle reddedildi.")


def request_json(path, payload=None, timeout=None):
    # Sistem proxy ayarları ve HTTP yönlendirmeleri yerel kodu dışarı taşıyamaz.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(config.OLLAMA_URL + path, data=data,
                      headers={"Content-Type": "application/json"})
    try:
        with opener.open(request, timeout=timeout or config.REQUEST_TIMEOUT) as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000:
            raise AnalysisError("Ollama yanıtı beklenenden büyük.")
        return json.loads(raw)
    except HTTPError as exc:
        raise AnalysisError(f"Ollama isteği başarısız (HTTP {exc.code}). Modeli ve servisi kontrol edin.") from exc
    except (URLError, OSError, socket.timeout) as exc:
        raise AnalysisError("Yerel Ollama servisine ulaşılamadı veya süre doldu. Ollama'nın çalıştığını kontrol edin.") from exc
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AnalysisError("Ollama geçerli JSON döndürmedi. Analizi yeniden deneyin.") from exc


def check_model():
    result = request_json("/api/tags")
    if not isinstance(result, dict) or not isinstance(result.get("models"), list):
        raise AnalysisError("Ollama model listesi okunamadı.")
    models = {m.get("name"): m for m in result["models"] if isinstance(m, dict)}
    if config.OLLAMA_MODEL not in models:
        raise AnalysisError(
            f"'{config.OLLAMA_MODEL}' yerel model listesinde bulunamadı. "
            "OLLAMA_MODEL ayarını mevcut model adıyla eşleştirin. Otomatik indirme yapılmadı."
        )
    # OWASP LLM03 (Supply Chain): raporun hangi model içeriğiyle üretildiği manifest
    # digest değeriyle kaydedilir; aynı ad altında değişen model fark edilebilir.
    model = models[config.OLLAMA_MODEL]
    digest = model.get("digest")
    details = model.get("details") if isinstance(model.get("details"), dict) else {}
    return {"name": config.OLLAMA_MODEL,
            "digest": digest if isinstance(digest, str) else None,
            "parameter_size": details.get("parameter_size"),
            "quantization": details.get("quantization_level")}


def chat_json(system, user, schema, max_tokens=None):
    # Tokenizer bağımlılığı eklemeden konservatif UTF-8 bayt bütçesi.
    prompt_bytes = len((system + user + json.dumps(schema, ensure_ascii=False)).encode("utf-8"))
    if prompt_bytes > config.PROMPT_BYTE_BUDGET:
        raise AnalysisError("Kaynak ve yardımcı bağlam model bütçesini aşıyor. "
                            "Parça boyutunu küçültün; bu parça analiz edilmedi.")
    budget = _BUDGET.get()
    timeout = None
    if budget is not None:
        timeout = max(1, min(config.REQUEST_TIMEOUT, budget.take()))
    result = request_json("/api/chat", timeout=timeout, payload={
        "model": config.OLLAMA_MODEL,
        "stream": False,
        "format": schema,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "options": {"temperature": 0, "num_ctx": config.CONTEXT_SIZE,
                    "num_predict": max_tokens or config.MAX_OUTPUT_TOKENS,
                    "repeat_penalty": 1.15, "repeat_last_n": 128},
    })
    if not isinstance(result, dict):
        raise AnalysisError("Ollama yanıt biçimi geçersiz.")
    if result.get("done_reason") == "length":
        raise AnalysisError("Model yanıtı uzunluk sınırında kesildi. Daha küçük bir dosya deneyin.", str(result.get("message", ""))[:16000])
    if isinstance(result.get("prompt_eval_count"), int) and result["prompt_eval_count"] >= config.CONTEXT_SIZE - 256:
        raise AnalysisError("Model bağlam sınırına ulaştı; kaynak bağlamının tam işlendiği doğrulanamadı.")
    try:
        content = result["message"]["content"].strip()
        # Bazı modeller JSON'u Markdown kod bloğuna sarabilir.
        if content.startswith("```") and content.endswith("```"):
            content = "\n".join(content.splitlines()[1:-1])
        parsed = json.loads(content)
        if not isinstance(parsed, dict):
            raise ValueError("Nesne bekleniyordu")
        return parsed
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
        raise AnalysisError("Model yanıtı geçerli bir JSON nesnesi değil. Analizi yeniden deneyin.", str(result.get("message", ""))[:16000]) from exc
