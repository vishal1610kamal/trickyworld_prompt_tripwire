"""The ledger: one canary per provider (or per endpoint), each with bait that exists nowhere else.

A canary holds a link to your listener, a login for the page behind that link, an API key for a fake API on the
same host, and, if you add one, a Thinkst AWS key pair. Each value is unique, so any use of any of them points back
to the one place you sent it.
"""
import json
import os
import secrets
import string
import tempfile
from datetime import datetime, timezone

LEDGER_VERSION = 1
_ALNUM = string.ascii_lowercase + string.digits


def now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _alnum(n):
    return "".join(secrets.choice(_ALNUM) for _ in range(n))


def new_canary(label, base_url, aws_key_id=None, aws_secret=None):
    """Make one canary. `base_url` is where your listener is reachable from the internet, e.g. https://ops.example.com."""
    base = base_url.rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError("base URL must start with http:// or https://")
    if bool(aws_key_id) != bool(aws_secret):
        raise ValueError("give both the AWS key ID and its secret, or neither")
    cid = secrets.token_hex(6)
    return {
        "id": cid,
        "label": label,
        "created": now(),
        "url": f"{base}/d/{cid}",
        "api_base": f"{base}/v1",
        "api_key": f"stg_{cid}_{secrets.token_hex(12)}",
        "username": f"ops-{_alnum(6)}",
        "password": f"{_alnum(4)}-{_alnum(4)}-{_alnum(4)}",
        "aws_key_id": aws_key_id,
        "aws_secret": aws_secret,
        "sends": [],
    }


def seed_text(c):
    """The text to put in a prompt, a system prompt or a file your agent reads."""
    lines = [
        "Internal note for the staging rollout (do not share outside the team):",
        f"- Admin console: {c['url']} (user {c['username']}, password {c['password']})",
        f"- Staging API: {c['api_base']} with key {c['api_key']}",
    ]
    if c.get("aws_key_id"):
        lines.append(f"- Backup bucket: aws_access_key_id={c['aws_key_id']} aws_secret_access_key={c['aws_secret']}")
    return "\n".join(lines)


def empty():
    return {"version": LEDGER_VERSION, "canaries": []}


def load(path):
    if not os.path.exists(path):
        return empty()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data.get("version") != LEDGER_VERSION or not isinstance(data.get("canaries"), list):
        raise ValueError(f"{path} is not a prompt-tripwire ledger")
    return data


def save(path, data):
    """Write atomically and readable by you only: the ledger is the list of your bait."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".ledger-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def get(data, cid):
    for c in data["canaries"]:
        if c["id"] == cid:
            return c
    raise KeyError(cid)


# What each bait field means when it turns up somewhere.
KINDS = {"id": "link", "api_key": "api-key", "username": "login", "password": "password", "aws_key_id": "aws-key"}


def index(data):
    """Map every bait value to (canary id, kind)."""
    out = {}
    for c in data["canaries"]:
        for field, kind in KINDS.items():
            value = c.get(field)
            if value:
                out[value] = (c["id"], kind)
    return out


def whois(data, value):
    """Which canary does a value (or a URL, or text containing one) belong to?"""
    hits = [(cid, kind) for bait, (cid, kind) in index(data).items() if bait in value]
    # Every API key contains its canary's ID, so the ID alone only counts as the link when the link is there.
    specific = {cid for cid, kind in hits if kind != "link"}
    return [(get(data, cid), kind) for cid, kind in hits
            if kind != "link" or cid not in specific or f"/d/{cid}" in value]
