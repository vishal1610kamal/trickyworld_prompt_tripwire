"""Check that Claude Code can't read a project's .env files, and say where its prompts go.

Reads the same settings files Claude Code reads (managed, user, project, local), then tests concrete paths against
the `Read(...)` deny rules the way Claude Code's permission docs describe them (gitignore patterns with four anchor
types), and the sandbox settings that stop the reads permission rules don't cover (`grep -r`, scripts).

It only reads files. It does not change your settings: it prints a block to paste.
"""
import json
import os
import re
import shutil
import sys
import urllib.parse

MANAGED = {
    "linux": "/etc/claude-code/managed-settings.json",
    "darwin": "/Library/Application Support/ClaudeCode/managed-settings.json",
}

# Files whose contents end up in Claude's context if it reads them.
SAMPLES = [".env", ".env.local", ".env.production", "config/.env", "apps/api/.env.staging"]
ANTHROPIC_HOSTS = {"api.anthropic.com"}

RECOMMENDED_USER = {
    "permissions": {
        "deny": [
            "Read(.env)",
            "Read(.env.*)",
            "Read(~/.aws/**)",
            "Read(~/.ssh/**)",
        ]
    },
    "sandbox": {
        "enabled": True,
        "allowUnsandboxedCommands": False,
        "filesystem": {"denyRead": ["~/**/.env", "~/**/.env.*"]},
        "credentials": {
            "files": [
                {"path": "~/.aws/credentials", "mode": "deny"},
                {"path": "~/.ssh", "mode": "deny"},
            ],
        },
    },
}
RECOMMENDED_PROJECT = {"sandbox": {"filesystem": {"denyRead": ["./**/.env", "./**/.env.*"]}}}


def _glob_re(pattern):
    """gitignore-style glob to regex: `**` crosses folders, `*` and `?` don't."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return "".join(out)


def rule_matches(pattern, path, cwd, home, anchor):
    """Does one Read/Edit rule pattern match an absolute path? Anchors as Claude Code's permission docs describe
    them: //abs, ~/home, /path relative to the settings source, path or ./path relative to the working directory.
    A bare name (no slash) matches at any depth, and so does a single folder such as secrets/** in a deny rule.
    Returns (matched, is_negation)."""
    neg = pattern.startswith("!")
    if neg:
        pattern = pattern[1:]
    if pattern.startswith("//"):
        base, rest = "/", pattern[2:]
    elif pattern.startswith("~/"):
        base, rest = home, pattern[2:]
    elif pattern.startswith("/"):
        base, rest = anchor, pattern[1:]
    elif pattern.startswith("./"):
        base, rest = cwd, pattern[2:]
    else:
        base, rest = cwd, pattern
        if "/" not in rest.rstrip("/") or re.fullmatch(r"[^/*]+/\*\*", rest):
            rest = "**/" + rest
    rest = rest.rstrip("/")
    rx = re.escape(base.rstrip("/")) + "/" + _glob_re(rest) + ("" if rest.endswith("**") else "(?:/.*)?")
    return bool(re.fullmatch(rx, path)), neg


def denied(rules, path, cwd, home):
    """rules: [(pattern, anchor, source)] in file order. Within one settings file a later `!pattern` carves its
    matches out of the rules before it; a deny in any file blocks the path."""
    state = {}
    for pattern, anchor, source in rules:
        matched, neg = rule_matches(pattern, path, cwd, home, anchor)
        if matched:
            state[source] = not neg
    return any(state.values())


def sandbox_path(p, home, source_dir):
    """Sandbox paths resolve differently from permission rules: / is absolute, ~/ is home, ./ or nothing is the
    settings source (the project root for project settings, ~/.claude for user settings)."""
    if p.startswith("//"):
        return p[1:]
    if p.startswith("/"):
        return p
    if p.startswith("~/"):
        return os.path.join(home, p[2:])
    return os.path.join(source_dir, p[2:] if p.startswith("./") else p)


def sandbox_covers(patterns, path):
    for p in patterns:
        rx = _glob_re(p.rstrip("/"))
        if re.fullmatch(rx + "(?:/.*)?", path):
            return True
    return False


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except FileNotFoundError:
        return None, None
    except (ValueError, OSError) as e:
        return None, f"{path}: {e}"


def load_sources(project, home):
    """[(name, path, settings, anchor dir for /path rules, base dir for sandbox ./paths)] in precedence order."""
    out, errors = [], []
    managed = MANAGED.get(sys.platform)
    candidates = []
    if managed:
        candidates.append(("managed", managed, project, os.path.dirname(managed)))
    candidates += [
        ("local", os.path.join(project, ".claude", "settings.local.json"), project, project),
        ("project", os.path.join(project, ".claude", "settings.json"), project, project),
        ("user", os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".claude"),
         os.path.join(home, ".claude")),
    ]
    for name, path, anchor, sbase in candidates:
        data, err = _read(path)
        if err:
            errors.append(err)
        if data is not None:
            out.append((name, path, data, anchor, sbase))
    return out, errors


def check(project, home=None, environ=None, which=shutil.which):
    project = os.path.abspath(project)
    home = home or os.path.expanduser("~")
    environ = os.environ if environ is None else environ
    sources, errors = load_sources(project, home)
    findings = [("FAIL", e) for e in errors]

    rules, deny_read, sb_enabled, strict, env_block = [], [], None, False, {}
    for name, path, data, anchor, sbase in sources:
        perms = data.get("permissions") or {}
        for r in perms.get("deny") or []:
            m = re.fullmatch(r"Read\((.+)\)", r.strip())
            if m:
                rules.append((m.group(1), anchor, path))
        sb = data.get("sandbox") or {}
        if sb_enabled is None and "enabled" in sb:
            sb_enabled = bool(sb["enabled"])
        if sb.get("allowUnsandboxedCommands") is False:
            strict = True  # a false in any scope holds, per the sandbox docs
        for p in (sb.get("filesystem") or {}).get("denyRead") or []:
            deny_read.append(sandbox_path(p, home, sbase))
        for f in (sb.get("credentials") or {}).get("files") or []:
            if f.get("mode") == "deny" and f.get("path"):
                deny_read.append(sandbox_path(f["path"], home, sbase))
        for k, v in (data.get("env") or {}).items():
            env_block.setdefault(k, (v, name))

    # 1. Claude's file tools and the shell commands it recognises (cat, head, tail, sed, tee, redirections).
    samples = [os.path.join(project, s) for s in SAMPLES]
    real = []
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor", ".venv", "venv", "__pycache__")]
        real += [os.path.join(root, f) for f in files if f == ".env" or f.startswith(".env.")]
        if len(real) > 200:
            break
    open_paths = [p for p in sorted(set(samples + real)) if not denied(rules, p, project, home)]
    if not rules:
        findings.append(("FAIL", "No Read(...) deny rules at all: Claude Code's file tools can read .env files."))
    elif open_paths:
        shown = ", ".join(os.path.relpath(p, project) for p in open_paths[:6])
        findings.append(("FAIL", f"Readable by Claude's file tools: {shown}"
                         + (" (real files)" if any(p in real for p in open_paths) else "")))
    else:
        findings.append(("OK", "Read deny rules cover .env and .env.* at any depth in this project."))

    # 2. What permission rules can't stop: `grep -r` and scripts that open files themselves.
    if not sb_enabled:
        findings.append(("WARN", "Sandbox is off: `grep -r`, a Python or Node script, or any command that opens .env "
                                 "without naming it can still read it (Claude Code's docs say so)."))
    else:
        gaps = [p for p in sorted(set(samples + real)) if not sandbox_covers(deny_read, p)]
        if gaps:
            findings.append(("WARN", "Sandbox is on, but denyRead doesn't cover "
                             + ", ".join(sorted({os.path.relpath(p, project) for p in gaps})[:6])))
        else:
            findings.append(("OK", "Sandbox denyRead covers the .env paths too."))
        if not strict:
            findings.append(("WARN", "allowUnsandboxedCommands isn't false: Claude can ask to rerun a blocked command "
                                     "outside the sandbox."))
        if sys.platform.startswith("linux"):
            missing = [t for t in ("bwrap", "socat") if not which(t)]
            if missing:
                findings.append(("WARN", f"Sandbox needs {' and '.join(missing)} on Linux (packages bubblewrap, "
                                         "socat); without them it can't start."))

    if os.path.exists(os.path.join(project, ".claudeignore")):
        findings.append(("WARN", ".claudeignore has no effect in Claude Code: move its entries into Read deny rules."))

    # 3. Where prompts go. Everything Claude reads, .env included, is part of the next request.
    base, origin = environ.get("ANTHROPIC_BASE_URL"), "environment"
    if not base and "ANTHROPIC_BASE_URL" in env_block:
        base, origin = env_block["ANTHROPIC_BASE_URL"][0], env_block["ANTHROPIC_BASE_URL"][1] + " settings"
    if base:
        host = urllib.parse.urlsplit(base).hostname or base
        if host not in ANTHROPIC_HOSTS:
            findings.append(("WARN", f"ANTHROPIC_BASE_URL ({origin}) sends every prompt, and every file Claude reads, "
                                     f"to {host}. Check who runs it and what it keeps."))
    return {
        "project": project,
        "sources": [(name, path) for name, path, *_ in sources],
        "findings": findings,
        "ok": not any(level == "FAIL" for level, _ in findings),
    }


def render(result):
    lines = [f"Claude Code settings for {result['project']}"]
    lines += [f"  read: {name} {path}" for name, path in result["sources"]] or ["  read: no settings files found"]
    lines += [f"{level:5} {text}" for level, text in result["findings"]]
    if not result["ok"] or any(level == "WARN" for level, _ in result["findings"]):
        lines += ["", "Add to ~/.claude/settings.json (merge with what's there):",
                  json.dumps(RECOMMENDED_USER, indent=2),
                  "", "For projects outside your home folder, add to <project>/.claude/settings.json:",
                  json.dumps(RECOMMENDED_PROJECT, indent=2)]
    return "\n".join(lines)
