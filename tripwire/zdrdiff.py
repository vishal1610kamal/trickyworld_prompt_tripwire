"""Compare two copies of OpenRouter's public ZDR list and check what became of every endpoint that left it.

The list lives at https://openrouter.ai/api/v1/endpoints/zdr. The Internet Archive keeps copies of it; pass two
archive timestamps (or two saved JSON files) and, with `live`, the tool asks OpenRouter's public models API whether
each removed endpoint is still served today, without ZDR, or gone.

An endpoint is the triple (provider name, model ID, endpoint slug). OpenRouter's own count of removals and this one
can differ: the list also changes when models are retired or endpoints get a new slug, which is why every removed
endpoint gets a status instead of being counted as a privacy change.
"""
import gzip
import json
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

from . import openrouter as OR

ZDR_URL = "https://openrouter.ai/api/v1/endpoints/zdr"
CDX = "https://web.archive.org/cdx/search/cdx"

SERVED = "still served, no ZDR"
SERVED_RETAGGED = "still served under another slug, no ZDR"
BACK = "back on the ZDR list (new slug)"
GONE = "gone (model or endpoint retired)"


def _get(url, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": OR.UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
    if body[:2] == b"\x1f\x8b":  # the archive replays the gzip body OpenRouter sent it
        body = gzip.decompress(body)
    return json.loads(body.decode("utf-8"))


def snapshots(since="20261001"):
    """Archive copies of the ZDR list: [(timestamp, status code)]."""
    q = urllib.parse.urlencode({"url": ZDR_URL.split("://", 1)[1], "from": since, "output": "json",
                                "fl": "timestamp,statuscode"})
    rows = _get(f"{CDX}?{q}")
    return [(ts, code) for ts, code in rows[1:]] if rows else []


def load(source):
    """A 14-digit archive timestamp, or a path to a saved copy of the list."""
    if source.isdigit() and len(source) == 14:
        data = _get(f"https://web.archive.org/web/{source}id_/{ZDR_URL}")
    else:
        with open(source, encoding="utf-8") as f:
            data = json.load(f)
    return data["data"] if isinstance(data, dict) else data


def key(e):
    return (e["provider_name"], e["model_id"], e["tag"])


def diff(old, new):
    old_k, new_k = {key(e) for e in old}, {key(e) for e in new}
    removed = sorted(old_k - new_k)
    added = sorted(new_k - old_k)
    return removed, added


def emptied(old, new):
    """Providers that had ZDR endpoints in `old` and none in `new`, with how many they lost."""
    before = Counter(e["provider_name"] for e in old)
    after = Counter(e["provider_name"] for e in new)
    return {p: n for p, n in before.items() if not after.get(p)}


def live_endpoints(models, fetch=None, delay=0.25):
    """{model: [(provider name, slug)]} from OpenRouter's public models API (one request per model)."""
    fetch = fetch or OR.model_endpoints
    out = {}
    for i, m in enumerate(sorted(models)):
        try:
            out[m] = [(e["provider_name"], e["tag"]) for e in fetch(m)]
        except OR.ApiError as e:
            if e.status != 404:
                raise
            out[m] = []
        if delay and i < len(models) - 1:
            time.sleep(delay)
    return out


def classify(removed, live, live_zdr):
    """Give every removed endpoint a status against today's endpoints and today's ZDR list."""
    on_zdr = {(e["provider_name"], e["model_id"]) for e in live_zdr}
    out = []
    for prov, model, tag in removed:
        served = live.get(model, [])
        if (prov, model) in on_zdr:
            status = BACK
        elif (prov, tag) in served:
            status = SERVED
        elif any(p == prov for p, _ in served):
            status = SERVED_RETAGGED
        else:
            status = GONE
        out.append({"provider": prov, "model": model, "tag": tag, "status": status})
    return out


def summary(old, new, rows):
    """Per-provider counts, and which providers lost every ZDR endpoint they had."""
    gone_all = emptied(old, new)
    per = defaultdict(Counter)
    for r in rows:
        per[r["provider"]][r["status"]] += 1
    providers = []
    for prov, counts in sorted(per.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        providers.append({"provider": prov, "removed": sum(counts.values()), "lost_all": prov in gone_all,
                          **{s: counts.get(s, 0) for s in (SERVED, SERVED_RETAGGED, BACK, GONE)}})
    lost_all = [r for r in rows if r["provider"] in gone_all]
    still = [r for r in lost_all if r["status"] in (SERVED, SERVED_RETAGGED)]
    return {
        "old_count": len(old),
        "new_count": len(new),
        "removed": len(rows),
        "providers": providers,
        "lost_all_providers": sorted(gone_all, key=lambda p: (-gone_all[p], p)),
        "lost_all_endpoints": len(lost_all),
        "lost_all_still_served": len(still),
        "lost_all_still_served_models": len({r["model"] for r in still}),
    }


def markdown(s, old_label, new_label):
    lines = [
        f"ZDR list {old_label}: {s['old_count']} endpoints; {new_label}: {s['new_count']}. "
        f"{s['removed']} endpoints left the list between the two.",
        "",
        f"| Provider | Left the list | {SERVED} | {SERVED_RETAGGED} | {BACK} | {GONE} | Lost every ZDR endpoint |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in s["providers"]:
        lines.append(f"| {p['provider']} | {p['removed']} | {p[SERVED]} | {p[SERVED_RETAGGED]} | {p[BACK]} | "
                     f"{p[GONE]} | {'yes' if p['lost_all'] else 'no'} |")
    lines += [
        "",
        f"Providers that lost every ZDR endpoint: {len(s['lost_all_providers'])} "
        f"({', '.join(s['lost_all_providers'])}), {s['lost_all_endpoints']} endpoints in all; "
        f"{s['lost_all_still_served']} of them, across {s['lost_all_still_served_models']} models, are still served "
        "without ZDR.",
    ]
    return "\n".join(lines)
