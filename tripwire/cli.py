"""python3 -m tripwire <command>: see README.md, or `python3 -m tripwire <command> --help`."""
import argparse
import json
import os
import sys

from . import __version__
from . import claudecheck as CC
from . import ledger as L
from . import listener as LS
from . import openrouter as OR
from . import report as R
from . import zdrdiff as Z

LOST_FILE = os.path.join(os.path.dirname(__file__), "data", "lost-zdr-2026-11-19-21.json")


def _lost():
    try:
        with open(LOST_FILE, encoding="utf-8") as f:
            return json.load(f)["endpoints"]
    except FileNotFoundError:
        return []


def _key(args):
    key = os.environ.get(args.key_env)
    if not key:
        raise SystemExit(f"Set {args.key_env} to your OpenRouter API key (it is read from the environment only).")
    return key


def cmd_plant(args):
    if args.aws_key_id and len(args.labels) > 1:
        raise ValueError("one AWS canary key per label: an alert must point back to one provider")
    data = L.load(args.ledger)
    made = []
    for label in args.labels:
        c = L.new_canary(label, args.base_url, args.aws_key_id, args.aws_secret)
        data["canaries"].append(c)
        made.append(c)
    L.save(args.ledger, data)
    for c in made:
        print(f"# {c['label']}  [{c['id']}]\n{L.seed_text(c)}\n")
    print(f"{len(made)} canary(ies) added to {args.ledger}. Put each block only in prompts for its own provider.")
    return 0


def cmd_seed(args):
    print(L.seed_text(L.get(L.load(args.ledger), args.id)))
    return 0


def cmd_whois(args):
    found = L.whois(L.load(args.ledger), args.value)
    for c, kind in found:
        print(f"{kind}: {c['label']} [{c['id']}], planted {c['created']}, sent {len(c.get('sends', []))} time(s)")
    if not found:
        print("Not one of your canaries.")
    return 0 if found else 1


def cmd_serve(args):
    watch = LS.Watch(args.ledger, args.log, trust_proxy=args.trust_proxy, log_all=args.log_all)
    server = LS.make_server(args.host, args.port, watch)
    print(f"[tripwire] listening on http://{args.host}:{server.server_address[1]}, ledger {args.ledger}, "
          f"hits to {args.log}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def cmd_report(args):
    rows = R.summarize(L.load(args.ledger), LS.read_hits(args.log))
    print(json.dumps(rows, indent=1) if args.json else R.render(rows))
    return 1 if any(r["hits"] for r in rows) else 0


def cmd_lock(args):
    zdr = OR.zdr_endpoints()
    try:
        block = OR.strict_provider(args.model, zdr, args.allow_safety_retention, args.ignore or (), args.tiers)
    except OR.NoPrivateRoute as e:
        print(f"No private route: {e}. Pick another model, or use your own key with a ZDR agreement (BYOK).")
        block = None
    if args.json:
        print(json.dumps({"model": args.model, "provider": block}, indent=1))
        return 0 if block else 1
    if block:
        print('Add this "provider" object to every request for ' + args.model + ":")
        print(json.dumps({"provider": block}, indent=2))
    rows = OR.check_model(args.model, zdr, OR.model_endpoints(args.model), _lost())
    print(f"\n{'Status':28} {'Provider':22} Endpoint")
    for r in rows:
        flag = "  (left the ZDR list 19-21 Nov 2026)" if r["lost_zdr_2026_11"] else ""
        print(f"{r['status']:28} {r['provider']:22} {r['tag']}{flag}")
    return 0 if block else 1


def cmd_account(args):
    key = _key(args)
    zdr = OR.zdr_endpoints()
    gaps = OR.account_gaps(OR._request("GET", "/models/user?output_modalities=all", key=key)["data"], zdr)
    if not gaps:
        print("Every model your key can use has a ZDR endpoint: ZDR looks enforced for all model groups.")
        return 0
    print(f"Your key can use {len(gaps)} model(s) with no endpoint on the ZDR list, so ZDR isn't enforced for every "
          "model group (or you reach them through your own key or a private endpoint):")
    for m in gaps[: args.limit]:
        print("  " + m)
    if len(gaps) > args.limit:
        print(f"  ... and {len(gaps) - args.limit} more (--limit)")
    print("Fix: openrouter.ai/settings/privacy, turn on ZDR for every model group and choose 'ZDR only'.")
    return 1


def cmd_send(args):
    key = _key(args)
    data = L.load(args.ledger)
    c = L.get(data, args.canary)
    sent = OR.send_seed(key, args.model, args.endpoint, L.seed_text(c), zdr=not args.no_zdr)
    c.setdefault("sends", []).append(sent)
    L.save(args.ledger, data)
    print(f"Sent canary {c['id']} ({c['label']}) to {args.model} via {args.endpoint}; "
          f"served by {sent['provider_name'] or 'unknown'}; generation {sent['generation_id']}")
    return 0


def cmd_sweep(args):
    """One canary per endpoint of a model, each sent only to its own endpoint."""
    key = _key(args)
    endpoints = OR.model_endpoints(args.model)
    zdr_tags = {e["tag"] for e in OR.zdr_endpoints() if e["model_id"] == args.model}
    data = L.load(args.ledger)
    for e in endpoints:
        if args.zdr_only and e["tag"] not in zdr_tags:
            continue
        c = L.new_canary(f"{args.model} via {e['tag']}", args.base_url)
        data["canaries"].append(c)
        try:
            c["sends"].append(OR.send_seed(key, args.model, e["tag"], L.seed_text(c), zdr=e["tag"] in zdr_tags))
            print(f"sent {c['id']} -> {e['tag']} ({e['provider_name']})")
        except OR.ApiError as err:
            c["send_error"] = str(err)
            print(f"failed {e['tag']}: {err}")
        L.save(args.ledger, data)
    return 0


def cmd_serving(args):
    """Which providers still serve models on OpenRouter, from its public API (about 3 minutes for every model)."""
    listed = sorted(p["name"] for p in OR.providers())
    counts = OR.endpoints_per_provider({m["id"] for m in OR.all_models()}, delay=args.delay)
    names = args.provider or listed
    width = max(len(n) for n in names)
    for name in names:
        print(f"{name:{width}}  {counts.get(name, 0):4} endpoint(s)" + ("" if name in listed else "  (not listed)"))
    idle = [n for n in listed if not counts.get(n)]
    print(f"\n{len(idle)} of {len(listed)} listed providers serve no model right now: {', '.join(idle)}")
    return 0


def cmd_zdr_snapshots(args):
    for ts, code in Z.snapshots(args.since):
        print(ts, code)
    return 0


def cmd_zdr_diff(args):
    old, new = Z.load(args.old), Z.load(args.new)
    removed, added = Z.diff(old, new)
    if args.live:
        live = Z.live_endpoints({m for _, m, _ in removed}, delay=args.delay)
        rows = Z.classify(removed, live, OR.zdr_endpoints())
    else:
        rows = [{"provider": p, "model": m, "tag": t, "status": "not checked (add --live)"} for p, m, t in removed]
    s = Z.summary(old, new, rows)
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "removed.json"), "w", encoding="utf-8") as f:
            json.dump({"old": args.old, "new": args.new, "summary": s, "removed": rows,
                       "added": [list(k) for k in added]}, f, indent=1)
        with open(os.path.join(args.out, "removed.csv"), "w", encoding="utf-8") as f:
            f.write("provider,model,endpoint,status\n")
            for r in rows:
                f.write(f"{r['provider']},{r['model']},{r['tag']},{r['status']}\n")
    print(Z.markdown(s, args.old, args.new) if args.live else
          f"{s['removed']} endpoints left the list; {len(added)} joined it. Providers that lost every ZDR endpoint: "
          + ", ".join(f"{p} ({Z.emptied(old, new)[p]})" for p in s["lost_all_providers"]))
    return 0


def cmd_claude_check(args):
    result = CC.check(args.project, home=args.home)
    print(json.dumps(result, indent=1) if args.json else CC.render(result))
    return 0 if result["ok"] else 1


def build():
    p = argparse.ArgumentParser(prog="python3 -m tripwire", description="Find out who else reads your prompts.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def ledger_opt(sp):
        sp.add_argument("--ledger", default="tripwire-ledger.json", help="where your canaries are kept")

    sp = sub.add_parser("plant", help="make canaries: one link, login and API key per label")
    sp.add_argument("labels", nargs="+", help="one label per provider or endpoint, e.g. deepinfra/fp8")
    sp.add_argument("--base-url", required=True, help="where the listener is reachable, e.g. https://ops.example.com")
    sp.add_argument("--aws-key-id", help="a Thinkst Canarytokens AWS key ID to include (one label only)")
    sp.add_argument("--aws-secret", help="its secret access key")
    ledger_opt(sp)
    sp.set_defaults(fn=cmd_plant)

    sp = sub.add_parser("seed", help="print a canary's text again")
    sp.add_argument("id")
    ledger_opt(sp)
    sp.set_defaults(fn=cmd_seed)

    sp = sub.add_parser("whois", help="which canary a key, ID, password or URL belongs to")
    sp.add_argument("value")
    ledger_opt(sp)
    sp.set_defaults(fn=cmd_whois)

    sp = sub.add_parser("serve", help="run the listener the bait points to")
    sp.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 only if no reverse proxy sits in front")
    sp.add_argument("--port", type=int, default=8088)
    sp.add_argument("--log", default="tripwire-hits.jsonl")
    sp.add_argument("--trust-proxy", action="store_true", help="take the client IP from X-Forwarded-For")
    sp.add_argument("--log-all", action="store_true", help="also record requests that carry no bait")
    ledger_opt(sp)
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("report", help="which canaries were used, when and from where")
    sp.add_argument("--log", default="tripwire-hits.jsonl")
    sp.add_argument("--json", action="store_true")
    ledger_opt(sp)
    sp.set_defaults(fn=cmd_report)

    sp = sub.add_parser("lock", help="the provider object that keeps a model on ZDR endpoints, and its routes today")
    sp.add_argument("--model", required=True, help="an OpenRouter model ID, e.g. deepseek/deepseek-v4.1-flash")
    sp.add_argument("--allow-safety-retention", action="store_true",
                    help="also allow endpoints that may keep prompts their safety filters flag")
    sp.add_argument("--ignore", action="append", help="an endpoint slug to leave out (repeatable)")
    sp.add_argument("--tiers", action="store_true", help="also allow service-tier endpoints (priority, flex...)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_lock)

    for name, fn, helptext in (("account", cmd_account, "does your account really enforce ZDR? (needs a key)"),
                               ("send", cmd_send, "send one canary to one endpoint (needs a key)"),
                               ("sweep", cmd_sweep, "one canary per endpoint of a model (needs a key)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("--key-env", default="OPENROUTER_API_KEY", help="environment variable holding the key")
        if name == "account":
            sp.add_argument("--limit", type=int, default=25)
        if name in ("send", "sweep"):
            sp.add_argument("--model", required=True)
            ledger_opt(sp)
        if name == "send":
            sp.add_argument("--endpoint", required=True, help="the exact endpoint slug, e.g. deepinfra/fp8")
            sp.add_argument("--canary", required=True, help="canary ID from `plant`")
            sp.add_argument("--no-zdr", action="store_true", help="send without zdr: true (for non-ZDR endpoints)")
        if name == "sweep":
            sp.add_argument("--base-url", required=True)
            sp.add_argument("--zdr-only", action="store_true", help="skip endpoints that aren't on the ZDR list")
        sp.set_defaults(fn=fn)

    sp = sub.add_parser("serving", help="live endpoints per provider on OpenRouter (public data)")
    sp.add_argument("--provider", action="append", help="provider name as OpenRouter shows it (repeatable)")
    sp.add_argument("--delay", type=float, default=0.25, help="seconds between model lookups")
    sp.set_defaults(fn=cmd_serving)

    sp = sub.add_parser("zdr-snapshots", help="Internet Archive copies of OpenRouter's ZDR list")
    sp.add_argument("--since", default="20261001")
    sp.set_defaults(fn=cmd_zdr_snapshots)

    sp = sub.add_parser("zdr-diff", help="compare two copies of the ZDR list")
    sp.add_argument("old", help="archive timestamp (14 digits) or saved JSON file")
    sp.add_argument("new", help="archive timestamp or saved JSON file")
    sp.add_argument("--live", action="store_true", help="check each removed endpoint against OpenRouter today")
    sp.add_argument("--delay", type=float, default=0.25, help="seconds between model lookups")
    sp.add_argument("--out", help="folder for removed.json and removed.csv")
    sp.set_defaults(fn=cmd_zdr_diff)

    sp = sub.add_parser("claude-check", help="can Claude Code read this project's .env files?")
    sp.add_argument("project", nargs="?", default=".")
    sp.add_argument("--home", help=argparse.SUPPRESS)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(fn=cmd_claude_check)
    return p


def main(argv=None):
    args = build().parse_args(argv)
    try:
        return args.fn(args)
    except (OR.ApiError, KeyError, ValueError, OSError) as e:
        print(f"tripwire: {e}", file=sys.stderr)
        return 3
