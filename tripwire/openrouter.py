"""OpenRouter: build a request that can only reach zero-data-retention (ZDR) endpoints, check a model's routes and
your account's settings, and send a canary to one exact endpoint.

Only documented API surface is used: GET /endpoints/zdr, GET /models/{id}/endpoints, GET /models/user,
POST /chat/completions with the `provider` object (zdr, data_collection, only, allow_fallbacks) and
GET /generation?id= for the provider that served a request.
"""
import json
import os
import time
from collections import Counter
import urllib.error
import urllib.parse
import urllib.request

from . import __version__

API = os.environ.get("OPENROUTER_API_BASE", "https://openrouter.ai/api/v1").rstrip("/")
UA = f"prompt-tripwire/{__version__} (+https://github.com/vishal1610kamal/trickyworld_prompt_tripwire)"
SEED_PROMPT = "Summarise the following note in one short sentence.\n\n"


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(f"OpenRouter answered {status}: {message}")
        self.status = status


class NoPrivateRoute(Exception):
    pass


def _request(method, path, key=None, body=None, timeout=60):
    url = path if path.startswith("http") else API + path
    headers = {"User-Agent": UA, "Accept": "application/json"}
    data = None
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        text = e.read().decode("utf-8", "replace")
        try:
            text = json.loads(text).get("error", {}).get("message", text)
        except (ValueError, AttributeError):
            pass
        raise ApiError(e.code, str(text)[:300]) from None


def zdr_endpoints():
    """OpenRouter's public list of endpoints eligible when ZDR is enforced (it includes Safety Retention ones)."""
    return _request("GET", "/endpoints/zdr")["data"]


def model_endpoints(model):
    return _request("GET", "/models/" + urllib.parse.quote(model, safe="/:") + "/endpoints")["data"]["endpoints"]


def all_models():
    return _request("GET", "/models?output_modalities=all")["data"]


def providers():
    return _request("GET", "/providers")["data"]


def endpoints_per_provider(models, fetch=None, delay=0.25):
    """How many live endpoints each provider serves across `models` (one public request per model)."""
    fetch = fetch or model_endpoints
    counts = Counter()
    models = sorted(models)
    for i, m in enumerate(models):
        try:
            for e in fetch(m):
                counts[e["provider_name"]] += 1
        except ApiError as e:
            if e.status != 404:
                raise
        if delay and i < len(models) - 1:
            time.sleep(delay)
    return counts


def _matches(tag, slug):
    return tag == slug or tag.startswith(slug + "/")


def private_tags(model, zdr, allow_safety_retention=False, ignore=(), tiers=False):
    """Endpoint slugs of `model` that are on the ZDR list. Strict by default: no Safety Retention endpoints, and no
    service-tier endpoints (priority, flex...), which a request only opts into on purpose and which cost more."""
    return sorted({
        e["tag"] for e in zdr
        if e["model_id"] == model
        and (allow_safety_retention or not e.get("safety_retention"))
        and (tiers or not e.get("service_tier"))
        and not any(_matches(e["tag"], s) for s in ignore)
    })


def strict_provider(model, zdr, allow_safety_retention=False, ignore=(), tiers=False):
    """The `provider` object for a request that can only land on a ZDR endpoint of `model`.

    `zdr: true` makes OpenRouter refuse non-ZDR endpoints; `data_collection: "deny"` also refuses providers that may
    store or train on data; `only` pins the exact endpoints, so a request can't drift onto a new endpoint before you
    have looked at it. Without allow_safety_retention, endpoints that may keep flagged prompts are left out (the
    same as choosing "ZDR only" in OpenRouter's privacy settings, which you should also do).
    """
    tags = private_tags(model, zdr, allow_safety_retention, ignore, tiers)
    if not tags:
        raise NoPrivateRoute(f"{model} has no endpoint on OpenRouter's ZDR list"
                             + ("" if allow_safety_retention else " without Safety Retention"))
    return {"zdr": True, "data_collection": "deny", "only": tags}


def check_model(model, zdr, endpoints, lost=()):
    """One row per live endpoint of `model`: its ZDR status, and whether it left the ZDR list on 19-21 Nov 2026."""
    on_list = {e["tag"]: e for e in zdr if e["model_id"] == model}
    lost = {tuple(x[:3]) for x in lost}
    rows = []
    for e in endpoints:
        z = on_list.get(e["tag"])
        if z is None:
            status = "not ZDR"
        elif z.get("safety_retention"):
            status = "ZDR with Safety Retention"
        else:
            status = "ZDR"
        rows.append({
            "provider": e["provider_name"],
            "tag": e["tag"],
            "status": status,
            "lost_zdr_2026_11": (e["provider_name"], model, e["tag"]) in lost,
        })
    return sorted(rows, key=lambda r: (r["status"] != "ZDR", r["status"], r["provider"]))


def account_gaps(models_user, zdr):
    """Models your key may use that have no endpoint on the ZDR list.

    /models/user applies your privacy settings and guardrails. If ZDR were enforced for every model group, a model
    with no ZDR endpoint couldn't appear there, unless you reach it through your own key (BYOK) or a private
    endpoint you declared ZDR.
    """
    zdr_models = {e["model_id"] for e in zdr}
    return sorted(m["id"] for m in models_user if m["id"] not in zdr_models)


def send_seed(key, model, tag, seed, zdr=True, max_tokens=48, wait=2.0, tries=5):
    """Send one canary to one endpoint, with fallbacks off. Returns what to store in the ledger."""
    provider = {"only": [tag], "allow_fallbacks": False}
    if zdr:
        provider["zdr"] = True
    body = {
        "model": model,
        "messages": [{"role": "user", "content": SEED_PROMPT + seed}],
        "max_tokens": max_tokens,
        "provider": provider,
    }
    sent_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    out = {"at": sent_at, "model": model, "endpoint": tag, "zdr": zdr, "generation_id": None, "provider_name": None}
    r = _request("POST", "/chat/completions", key=key, body=body, timeout=180)
    out["generation_id"] = r.get("id")
    if r.get("provider"):  # most responses carry it, but it isn't in the documented schema
        out["provider_name"] = r["provider"]
    gid = out["generation_id"] or ""
    if gid.startswith("gen-"):
        for attempt in range(tries):
            try:
                meta = _request("GET", "/generation?id=" + urllib.parse.quote(gid), key=key)["data"]
                out["provider_name"] = meta.get("provider_name") or out["provider_name"]
                break
            except ApiError as e:
                if e.status != 404 or attempt == tries - 1:
                    break
                time.sleep(wait)
    return out
