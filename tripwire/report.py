"""Join the ledger and the hit log: which canaries were used, how long after you sent them, from where."""
from collections import Counter

from . import ledger as L


def summarize(data, hits):
    rows = []
    for c in data["canaries"]:
        mine = sorted((h for h in hits if c["id"] in h.get("canaries", [])), key=lambda h: h["at"])
        sends = sorted(s["at"] for s in c.get("sends", []))
        start = sends[0] if sends else c["created"]
        first = mine[0]["at"] if mine else None
        kinds = Counter(m["kind"] for h in mine for m in h["matches"] if m["canary"] == c["id"])
        row = {
            "id": c["id"],
            "label": c["label"],
            "sent": len(sends),
            "start": start,
            "hits": len(mine),
            "first_hit": first,
            "hours_to_first_hit": None,
            "before_send": False,
            "kinds": dict(kinds),
            "sources": sorted({h["ip"] for h in mine}),
            "user_agents": [ua for ua, _ in Counter(h.get("user_agent", "") for h in mine).most_common(3)],
            "providers_seen": sorted({s.get("provider_name") for s in c.get("sends", []) if s.get("provider_name")}),
        }
        if first:
            hours = (L.parse_time(first) - L.parse_time(start)).total_seconds() / 3600
            row["hours_to_first_hit"] = round(hours, 1)
            row["before_send"] = bool(sends) and first < sends[0]
        rows.append(row)
    return rows


def render(rows):
    if not rows:
        return "No canaries in the ledger yet. Plant some with: python3 -m tripwire plant <label> --base-url <url>"
    out = []
    for r in rows:
        head = f"{r['label']}  [{r['id']}]"
        if not r["hits"]:
            state = "no use seen" + ("" if r["sent"] else " (not sent anywhere yet)")
            out.append(f"OK    {head}: {state}; planted {r['start']}")
            continue
        when = f"{r['hours_to_first_hit']} h after {'sending' if r['sent'] else 'planting'}"
        kinds = ", ".join(f"{k} x{n}" for k, n in sorted(r["kinds"].items()))
        out.append(f"USED  {head}: {r['hits']} request(s), first {r['first_hit']} ({when}); {kinds}")
        out.append(f"      from {', '.join(r['sources'][:8])}" + (" ..." if len(r["sources"]) > 8 else ""))
        if r["user_agents"]:
            out.append(f"      user agents: {' | '.join(ua or '(none)' for ua in r['user_agents'])}")
        if r["providers_seen"]:
            out.append(f"      served by: {', '.join(r['providers_seen'])}")
        if r["before_send"]:
            out.append("      note: first used before it was sent: the bait leaked somewhere else, check where you kept it")
    used = sum(1 for r in rows if r["hits"])
    out.append(f"\n{used} of {len(rows)} canaries used." + (" Treat each as a leak at the provider it went to:"
               " rotate anything real you sent there, then tell the provider and your router." if used else ""))
    return "\n".join(out)
