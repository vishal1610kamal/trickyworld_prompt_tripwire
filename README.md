# prompt-tripwire: find out who else reads your prompts

In November 2026, Dragos [reported](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens) that it had
sent about two million prompts with unique, trackable secrets to AI services, and watched who used them. Attackers had
been copying requests inside three hosting providers, resellers on an AI marketplace logged prompts, and a Chinese AI
lab's systems opened links from prompts marked "zero data retention" (ZDR). On 22 November OpenRouter
[off-boarded three providers and removed 125 endpoints from ZDR eligibility](https://openrouter.ai/blog/announcements/data-processing-incidents-on-inference-providers/),
without naming them.

This kit lets you run the same kind of check on the AI services you use, and close the obvious holes:

| Command | What it does |
|---|---|
| `plant` | Makes canaries: per provider (or per endpoint), a link, a login and an API key that exist nowhere else, plus an optional [Thinkst AWS key](https://docs.canarytokens.org/guide/aws-keys-token.html). Prints the text to put in prompts. |
| `serve` | Runs the small web server the bait points to. It answers like a staging console and a staging API, and records anyone who opens a link, signs in with a planted password or calls the API with a planted key. |
| `send`, `sweep` | Sends a canary through OpenRouter to **one exact endpoint**, fallbacks off, and records which provider served it (needs your OpenRouter key). `sweep` does every endpoint of a model, one canary each. |
| `report`, `whois` | Which canaries were used, how many hours after you sent them, from which addresses and user agents; `whois` maps a key, password or URL from an alert back to its provider. |
| `lock` | The `provider` object that keeps a request on ZDR endpoints of a model (`zdr`, `data_collection: "deny"`, `only`), and that model's endpoints today, flagging the ones that left the ZDR list in November. |
| `account` | Whether your OpenRouter account really enforces ZDR: lists models your key can use that have no ZDR endpoint at all (needs your key). |
| `claude-check` | Whether Claude Code can read a project's `.env` files: tests real paths against your `Read(...)` deny rules the way Claude Code's docs describe them, checks the sandbox, and warns when `ANTHROPIC_BASE_URL` sends your prompts to a third-party router. |
| `zdr-diff`, `zdr-snapshots` | Compares two copies of OpenRouter's public ZDR list (Internet Archive timestamps or saved files) and checks what became of every endpoint that left it. |
| `serving` | Live endpoints per provider on OpenRouter, from its public API. |

Python 3.10 or newer, standard library only. This is the code behind the TrickyWorld article
[Free LLM APIs: Who Else Reads Your Prompts?](https://www.trickyworld.in/artificial-intelligence-machine-learning/ai-agents/free-llm-api-who-reads-your-prompts/).

## What the November data shows

`zdr-diff` on the archive copies of OpenRouter's ZDR list from 19 November (21:04 UTC) and 21 November (21:15 UTC):

- **142 endpoints left the list.** Eight providers lost every ZDR endpoint they had, **125 in all**, the number
  OpenRouter gave: SiliconFlow 41, Novita 35, Z.AI 15, Tencent 9, Seed 9, Fish Audio 7, Moonshot AI 6, StepFun 3.
  The other 17 were routine changes (retired models, a new slug).
- On 26 November, SiliconFlow, Z.AI, Tencent, Seed, Fish Audio and Moonshot AI still served every one of those
  endpoints, and StepFun two of its three, **just without ZDR** (89 endpoints). Novita was still pulling endpoints:
  14 of its 35 were served at 08:20 UTC, 10 at 08:35 UTC.
- Phala's 20 ZDR endpoints and MiniMax's own 7 had already gone between 30 October and 12 November; neither serves
  any model on OpenRouter now. Together still serves 37 endpoints.

OpenRouter says some removals were precautionary. **Losing ZDR status is not evidence that a provider leaked
anything.** Full lists: [results/zdr-2026-11-19-to-21.md](results/zdr-2026-11-19-to-21.md),
[results/zdr-2026-10-30-to-11-12.md](results/zdr-2026-10-30-to-11-12.md),
[results/openrouter-serving-2026-11-26.txt](results/openrouter-serving-2026-11-26.txt).

Also in [results/](results/): the data policy of every `:free` model on OpenRouter (none of the 11 free text models
is on the ZDR list; all 11 keep prompts and 6 may train on them), and real Claude Code runs against the `.env` rules.

## Set a tripwire

You need a hostname you use for nothing else (so every request to it means something) pointing at a machine that
runs `serve`, ideally behind your normal reverse proxy with TLS.

```
python3 -m tripwire plant deepinfra/fp8 siliconflow/fp8 together --base-url https://ops.example.com
python3 -m tripwire serve --port 8088 --trust-proxy        # behind nginx/Apache proxying to 127.0.0.1:8088
```

Put each printed block only in prompts for its own provider: in a system prompt, a file your agent reads, a test
request. To send them yourself through OpenRouter, pinned to one endpoint each:

```
export OPENROUTER_API_KEY=...                              # read from the environment only, never stored
python3 -m tripwire send --model deepseek/deepseek-v4.1-flash --endpoint deepinfra/fp8 --canary <id>
python3 -m tripwire sweep --model deepseek/deepseek-v4.1-flash --base-url https://ops.example.com --zdr-only
python3 -m tripwire report                                 # exit code 1 if any canary was used
```

For a canary that fires even when nobody visits your host, make a free AWS key token at
[canarytokens.org](https://canarytokens.org/) (Thinkst emails you when it's used; their docs say the alert can take
2 to 30 minutes) and attach it to one label: `plant together --aws-key-id AKIA... --aws-secret ...`. When an alert
arrives, `whois AKIA...` tells you which provider it went to.

Dragos saw bait used within hours and also more than two months later, so leave the listener running. A hit means
the prompt was read by someone other than you and the model: rotate anything real you sent to that provider, tell
the provider and your router (with the request ID and time `send` recorded), and stop sending it sensitive data.

The listener never serves files or runs anything a visitor sends, reads at most 64 KB of a request body, and by
default records only requests that carry bait. It stores whether a planted password was used, not the passwords
people try; it does keep tried user names. Keep `tripwire-ledger.json` private: it is the list of your bait.

## Keep OpenRouter on ZDR routes

```
python3 -m tripwire lock --model moonshotai/kimi-k3.1-pro
```

prints a block like this to add to every request, then the model's endpoints with their status:

```json
{"provider": {"zdr": true, "data_collection": "deny", "only": ["akashml/fp4", "deepinfra/bf16", "..."]}}
```

- `zdr: true` limits routing to ZDR endpoints; `data_collection: "deny"` to providers that don't store data;
  `only` pins today's exact endpoints, so a request can't drift onto a new one you haven't looked at.
- By default the block leaves out **Safety Retention** endpoints (they may keep prompts that safety filters flag;
  OpenRouter's docs say self-serve accounts allow them unless you choose "ZDR only") and service-tier endpoints
  (priority, flex). `--allow-safety-retention` and `--tiers` add them.
- Also set it account-wide: [openrouter.ai/settings/privacy](https://openrouter.ai/settings/privacy), ZDR on for
  every model group, "ZDR only". Then `python3 -m tripwire account` checks that it took.
- ZDR doesn't cover plugins and server tools such as web search, per OpenRouter's ZDR page.

## Keep Claude Code away from .env

```
python3 -m tripwire claude-check /path/to/project
```

[claude/user-settings.example.json](claude/user-settings.example.json) is the block it suggests for
`~/.claude/settings.json`: `Read(.env)` and `Read(.env.*)` deny rules (a bare name matches at any depth under the
working directory) plus the sandbox. For projects outside your home folder (for example under `/var/www`), the
sandbox's `~/**/.env` doesn't reach them: add [claude/project-settings.example.json](claude/project-settings.example.json)
as the project's `.claude/settings.json`. A `.claudeignore` file does nothing in Claude Code.

Tested against Claude Code 2.1.332 ([results](results/claude-code-2.1.332-env-rules.md)): with the deny rules, the
Read tool, `cat .env` and an `@.env` mention were all refused and the secret never reached the answer, but
`grep -r` and a one-line Python script printed it. That gap is documented by Anthropic; the sandbox closes it, and
on Linux the sandbox needs `bubblewrap` and `socat`.

## Compare the ZDR list yourself

```
python3 -m tripwire zdr-snapshots --since 20261101
python3 -m tripwire zdr-diff 20261119210428 20261121211537 --live --out results/zdr-2026-11-19-to-21
python3 -m tripwire serving --provider Phala --provider Together --provider Novita
```

An endpoint is (provider, model, slug). Each removed one gets a status: still served without ZDR, served under
another slug, back on the list under a new slug, or gone. `--live` makes one public request per model (about
40 seconds for this window); `serving` looks at every model (about 4 minutes).

## Tests

```
python3 -m unittest                                         # 61 offline tests
TRIPWIRE_LIVE=1 python3 -m unittest tests.test_live_openrouter -v       # OpenRouter's public API + the archive
TRIPWIRE_CLAUDE_E2E=1 python3 -m unittest tests.test_live_claude -v     # real claude -p, about $0.01 on Haiku
```

The offline tests pass on Python 3.10.12, 3.11.14, 3.12.12 and 3.13.11, and both live sets passed on 26 November
2026. `send`, `sweep` and `account` were tested against a local stand-in for OpenRouter built from its API reference
(`provider` object, `/generation` with `provider_name`, `/models/user`), not against a real account.

## Limits

- A canary proves that a prompt was read, not where in the chain: a router often reports one upstream that is itself
  another router. Pinning one endpoint per canary narrows it as far as OpenRouter's routing allows.
- Bait only fires if someone uses it. Silence means nobody used *this* bait, not that nobody read the prompt.
- Send canaries only through your own accounts, to services you use.
