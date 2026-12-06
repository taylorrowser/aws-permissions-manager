#!/usr/bin/env python3
"""apm: the agent-side client for AWS Permissions Manager. Standard library only (Python 3.9+).

    apm login [--paste]            connect this machine (owner approves in the browser), or paste a key
    apm projects [--search TEXT]   projects and what each is allowed to do
    apm request --project P -a ACTION [-r ARN] --reason WHY [--for 3h] [--wait]
    apm request --project P --grant 'a1,a2=arn1,arn2' [--grant ...] --reason WHY   several grants, one request
    apm request ... --replaces Req22 [--replaces Req52g3]   grants the new request supersedes
    apm remove --project P --grant Req22 [-a ACTION] [-r ARN] --reason WHY   drop access you no longer need
    apm status [ID] | apm wait ID
    apm usage PROJECT              when each of a project's grants was last used
    apm use PROJECT                set up AWS profile apm-PROJECT (credentials stay out of view)
    apm credentials PROJECT        AWS credential_process helper (used by the profile)
    apm mcp                        MCP server over stdio (Claude Code, Codex)

Settings: APM_URL and APM_API_KEY override ~/.apm/client.json and ~/.apm/api-key.
"""
import argparse
import configparser
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.9.0"
DEFAULT_URL = "https://apm.taylorrowser.com"
HOME = Path(os.environ.get("APM_HOME", Path.home() / ".apm"))
CLIENT_FILE = HOME / "client.json"
KEY_FILE = HOME / "api-key"
PENDING_KEY_FILE = HOME / "pending-key"
CACHE = HOME / "cache"
STABLE_COPY = HOME / "bin" / "apm.py"
AWS_CONFIG = Path(os.environ.get("AWS_CONFIG_FILE", Path.home() / ".aws" / "config"))


class ApmError(Exception):
    pass


class UnknownMethod(Exception):
    pass


def redact(text):
    """Unexpected errors can quote request headers; never show an API key in tool output."""
    return re.sub(r"apm_[A-Za-z0-9_\-]+", "apm_[redacted]", text)


# ---------- settings and HTTP ----------

def _settings():
    saved = json.loads(CLIENT_FILE.read_text()) if CLIENT_FILE.exists() else {}
    url = (os.environ.get("APM_URL") or saved.get("url") or DEFAULT_URL).rstrip("/")
    key = (os.environ.get("APM_API_KEY") or "").strip() or (KEY_FILE.read_text().strip() if KEY_FILE.exists() else "")
    return url, key


def call(method, path, body=None, key=None):
    url, saved_key = _settings()
    key = key or saved_key
    if not key and not path.startswith("/api/connect"):
        raise ApmError("not connected to AWS Permissions yet: call the `connect` tool (or run `apm login`) "
                       "and have the owner approve it")
    headers = {"Content-Type": "application/json", "User-Agent": f"apm-client/{VERSION}"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            message = json.loads(e.read()).get("error", "")
        except Exception:
            message = ""
        raise ApmError(message or f"HTTP {e.code} from {url}")
    except urllib.error.URLError as e:
        raise ApmError(f"can't reach {url}: {e.reason}")


def _private_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


# ---------- operations shared by the CLI and MCP ----------

def connect(wait_seconds=0, open_browser=True):
    """Connect this machine without copying keys around: generate an API key locally, register only its
    hash, and wait for the owner to approve it on the dashboard. Returns (status, code_or_None, url)."""
    url, key = _settings()
    if key:
        try:
            call("GET", "/api/whoami", key=key)
            return "connected", None, url
        except ApmError as e:
            if "invalid API key" not in str(e):
                raise
    pending = json.loads(PENDING_KEY_FILE.read_text()) if PENDING_KEY_FILE.exists() else None
    if pending and pending.get("url") != url:
        pending = None
    if pending:
        status = _poll_connect(pending["key"], wait_seconds)
        if status in ("approved", "pending"):
            return ("connected" if status == "approved" else "pending"), pending["code"], pending["dashboard"]
        PENDING_KEY_FILE.unlink()
        if status == "rejected":
            return "rejected", pending["code"], pending["dashboard"]  # don't re-ask the owner unprompted
    new_key = "apm_" + secrets.token_urlsafe(32)
    name = f"{getpass.getuser()}@{socket.gethostname().split('.')[0]}"
    r = call("POST", "/api/connect", {"name": name, "key_hash": hashlib.sha256(new_key.encode()).hexdigest(),
                                      "prefix": new_key[:10]})
    _private_write(PENDING_KEY_FILE, json.dumps({"key": new_key, "code": r["code"], "dashboard": r["url"], "url": url}))
    if open_browser:
        _open(r["url"])
    status = _poll_connect(new_key, wait_seconds)
    return ("connected" if status == "approved" else status), r["code"], r["url"]


def _poll_connect(key, wait_seconds, poll=3):
    deadline = time.time() + wait_seconds
    while True:
        status = call("POST", "/api/connect/status", {"key": key})["status"]
        if status == "approved":
            _private_write(KEY_FILE, key + "\n")
            PENDING_KEY_FILE.unlink(missing_ok=True)
        if status != "pending" or time.time() >= deadline:
            return status
        time.sleep(min(poll, max(0.0, deadline - time.time())))


def _open(url):
    opener = "open" if sys.platform == "darwin" else "xdg-open" if shutil.which("xdg-open") else None
    if opener and not os.environ.get("APM_NO_BROWSER"):
        subprocess.Popen([opener, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def projects(search=""):
    from urllib.parse import quote
    return call("GET", "/api/projects" + (f"?search={quote(search)}" if search else ""))["projects"]


# How long a grant may last, as the owner can approve it: 1h, 3h, 1d, 1w or permanent.
DURATIONS = {"1h": 1, "3h": 3, "1d": 24, "24h": 24, "1w": 168, "168h": 168, "permanent": 0}


def hours(duration):
    """'3h' -> 3, 'permanent' -> 0. ApmError for anything the owner can't pick."""
    h = DURATIONS.get(str(duration).strip().lower())
    if h is None:
        raise ApmError(f"duration {duration!r} isn't one of 1h, 3h, 1d, 1w or permanent")
    return h


MAX_GRANTS = 9


def request(project, actions, resources, reason, duration=None, grants=None, replaces=None):
    """grants: [{"actions", "resources", "duration" (optional)}], one per resource set, instead of
    actions and resources. duration then applies to each grant that doesn't name its own. replaces:
    grants of the project (Req22, Req52g3, as `apm projects` shows them) that approving it revokes."""
    extra = {"replaces": list(replaces)} if replaces else {}
    if grants and (actions or resources):
        raise ApmError("give either grants or actions/resources, not both")
    if grants:
        if len(grants) > MAX_GRANTS:
            raise ApmError(f"at most {MAX_GRANTS} grants per request")
        body = {"project": project, "reason": reason, "grants": [], **extra}
        for g in grants:
            item = {"actions": list(g.get("actions") or []), "resources": list(g.get("resources") or []) or ["*"]}
            if "condition" in g:
                item["condition"] = g["condition"]
            d = g.get("duration") or duration
            if d is not None:
                item["suggested_hours"] = hours(d)
            body["grants"].append(item)
        return call("POST", "/api/requests", body)
    if not actions:
        raise ApmError("give at least one action, or grants")
    body = {"project": project, "actions": actions, "resources": resources or ["*"], "reason": reason, **extra}
    if duration is not None:
        body["suggested_hours"] = hours(duration)
    return call("POST", "/api/requests", body)


def parse_grant(text):
    """'s3:GetObject,s3:PutObject=arn:aws:s3:::b/*' -> {"actions": [...], "resources": [...]}. No
    '=...' means every resource."""
    if text.lstrip().startswith("{"):
        try:
            item = json.loads(text)
        except ValueError as e:
            raise ApmError(f"invalid JSON grant: {e}") from e
        return item
    acts, _, res = text.partition("=")
    actions = [a.strip() for a in acts.split(",") if a.strip()]
    if not actions:
        raise ApmError(f"--grant {text!r} names no actions; use 'action1,action2=arn1,arn2'")
    return {"actions": actions, "resources": [r.strip() for r in res.split(",") if r.strip()] or ["*"]}


def remove(project, grant, actions, resources, reason):
    """Drop the named actions or resources from one grant (Req22, Req52g3, as `apm projects` shows
    them), or the whole grant if neither is given. It takes effect at once: no approval needed."""
    return call("POST", "/api/remove", {"project": project, "grant": grant, "actions": list(actions or []),
                                        "resources": list(resources or []), "reason": reason})


def usage(project):
    from urllib.parse import quote
    return call("GET", f"/api/usage?project={quote(project)}")


def get_request(rid):
    return call("GET", f"/api/requests/{int(rid)}")


def wait(rid, timeout, poll=3):
    deadline = time.time() + timeout
    while True:
        r = get_request(rid)
        if r["status"] != "pending" or time.time() >= deadline:
            return r
        time.sleep(min(poll, max(0.0, deadline - time.time())))


def profile_name(project):
    return f"apm-{project}"


def use(project):
    """Point AWS profile apm-<project> at `apm credentials`, then check it works. Returns the profile."""
    fetch_credentials(project, refresh=True)  # fails clearly if nothing is granted yet
    script = _stable_copy()
    region = call("GET", "/api/whoami").get("region", "us-east-1")
    target = AWS_CONFIG.resolve() if AWS_CONFIG.is_symlink() else AWS_CONFIG  # write through a symlink
    text = _read_keeping_newlines(target)
    section = f"profile {profile_name(project)}"
    values = {"credential_process": f'"{sys.executable}" "{script}" credentials {project}', "region": region}
    new = upsert_profile(text, section, values)
    _check_config(new, section, values)  # never leave (or write) a file the AWS CLI can't read
    if new != text:
        target.parent.mkdir(parents=True, exist_ok=True)
        backup = target.with_name(target.name + ".apm-backup")
        if target.exists() and not backup.exists():
            shutil.copy2(target, backup)
        _replace_file(target, new)
    return profile_name(project)


# configparser's own patterns (botocore reads ~/.aws/config with RawConfigParser).
_SECTION_RE = re.compile(r"\[(?P<header>.+)\]")
_OPTION_RE = re.compile(r"(?P<option>.*?)\s*[=:]")


def _header(line):
    m = _SECTION_RE.match(line.strip())
    return m.group("header").strip() if m else None


def upsert_profile(text, section, values):
    """Set `values` in [section] of an AWS config file's text. Only that section's matching keys
    change (or the section is appended); every other line, comment and profile is kept as it was.
    Indented lines that continue another value are left alone, as configparser reads them."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += nl
    start = next((i for i, l in enumerate(lines) if _header(l) == section), None)
    if start is None:
        block = [f"[{section}]{nl}"] + [f"{k} = {v}{nl}" for k, v in values.items()]
        return "".join(lines + ([nl] if lines and lines[-1].strip() else []) + block)
    end = next((i for i in range(start + 1, len(lines)) if _header(lines[i])), len(lines))
    body, todo = [], dict(values)
    indent, seen_option, skipping = "", False, False
    for line in lines[start + 1:end]:
        stripped = line.strip()
        lead = line[:len(line) - len(line.lstrip())]
        if not stripped or stripped[0] in "#;":
            body.append(line)
            continue
        if seen_option and len(lead) > len(indent):  # continuation of the previous value
            if not skipping:
                body.append(line)
            continue
        m = _OPTION_RE.match(stripped)
        key = m.group("option").strip().lower() if m else None
        if key:
            seen_option, indent = True, lead
        skipping = key in values
        if skipping:
            if key in todo:
                body.append(f"{lead}{key} = {todo.pop(key)}{nl}")
            continue
        body.append(line)
    last = max((i for i, l in enumerate(body) if l.strip()), default=-1) + 1
    body[last:last] = [f"{indent}{k} = {v}{nl}" for k, v in todo.items()]
    return "".join(lines[:start + 1] + body + lines[end:])


def _check_config(text, section, values):
    """Refuse (leaving the file untouched) unless the AWS CLI's parser reads `values` back."""
    ini = configparser.RawConfigParser()
    try:
        ini.read_string(text)
        ok = all(ini.get(section, k, fallback=None) == v for k, v in values.items())
    except configparser.Error as e:  # its message can quote a line of the file, so don't echo it
        ok, line = False, getattr(e, "lineno", None) or getattr(e, "errors", [(None,)])[0][0]
        if line:
            raise ApmError(f"{AWS_CONFIG} can't be parsed ({type(e).__name__} near line {line}); it was left "
                           "unchanged. Fix it, then call get_aws_credentials again.")
    if not ok:
        raise ApmError(f"couldn't add profile [{section}] to {AWS_CONFIG} cleanly; it was left unchanged. "
                       "Check that section by hand, then call get_aws_credentials again.")


def _read_keeping_newlines(path):
    if not path.exists():
        return ""
    with open(path, newline="") as f:
        return f.read()


def _replace_file(path, text):
    """Write `text` to `path` atomically, keeping its permissions (0600 for a new file)."""
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.apm-")
    try:
        with os.fdopen(fd, "w", newline="") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _stable_copy():
    """Profiles call a copy under ~/.apm/bin so they keep working when the plugin updates or moves."""
    me = Path(__file__).resolve()
    if me != STABLE_COPY.resolve():
        if not STABLE_COPY.exists() or STABLE_COPY.read_bytes() != me.read_bytes():
            STABLE_COPY.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(me, STABLE_COPY)
            STABLE_COPY.chmod(0o755)
    return STABLE_COPY


def fetch_credentials(project, refresh=False):
    cache = CACHE / f"{project}.json"
    if not refresh and cache.exists():
        creds = json.loads(cache.read_text())
        expires = datetime.fromisoformat(creds["Expiration"].replace("Z", "+00:00"))
        if (expires - datetime.now(timezone.utc)).total_seconds() > 300:
            return creds
    for attempt in range(4):
        try:
            creds = call("POST", "/api/credentials", {"project": project})
            break
        except ApmError as e:
            if "retry" not in str(e) or attempt == 3:
                raise
            time.sleep(5)
    _private_write(cache, json.dumps(creds))
    return creds


# ---------- CLI ----------

def main(argv=None):
    p = argparse.ArgumentParser(prog="apm", description="Request and use scoped AWS permissions.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("login", help="connect this machine; the owner approves it in the dashboard")
    s.add_argument("--url", help=f"service URL (default {DEFAULT_URL})")
    s.add_argument("--paste", action="store_true", help="paste an API key created in the dashboard instead")
    s = sub.add_parser("projects", help="list projects and their permissions")
    s.add_argument("--search", default="", help="filter, e.g. s3:GetObject or a bucket name")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("request", help="ask the owner for permissions on a project")
    s.add_argument("--project", required=True)
    s.add_argument("--action", "-a", action="append", default=[], help="IAM action, repeatable")
    s.add_argument("--resource", "-r", action="append", default=[], help="resource ARN, repeatable (default *)")
    s.add_argument("--grant", "-g", action="append", default=[], metavar="'A1,A2=ARN1,ARN2'",
                   help="one grant: actions on resources, or a JSON object including a workload condition; repeat")
    s.add_argument("--reason", required=True)
    s.add_argument("--for", dest="duration", metavar="DURATION",
                   help="how long you need it: 1h, 3h, 1d, 1w or permanent (the owner decides)")
    s.add_argument("--replaces", action="append", default=[], metavar="GRANT",
                   help="a grant this request supersedes, as `apm projects` names it (Req22, Req52g3); repeatable")
    s.add_argument("--wait", action="store_true", help="block until the owner decides (up to 30 min)")
    s = sub.add_parser("remove", help="drop access a project no longer needs (no approval needed)")
    s.add_argument("--project", required=True)
    s.add_argument("--grant", required=True, help="the grant, exactly as `apm projects` names it (Req22, Req52g3)")
    s.add_argument("--action", "-a", action="append", default=[], help="an action to drop, repeatable")
    s.add_argument("--resource", "-r", action="append", default=[], help="a resource ARN to drop, repeatable")
    s.add_argument("--reason", required=True, help="why it's no longer needed, shown to the owner")
    s = sub.add_parser("status", help="show requests")
    s.add_argument("id", nargs="?", type=int)
    s.add_argument("--project")
    s = sub.add_parser("wait", help="block until a request is decided")
    s.add_argument("id", type=int)
    s.add_argument("--timeout", type=int, default=1800)
    s = sub.add_parser("usage", help="when each of a project's grants was last used")
    s.add_argument("project")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("use", help="set up AWS profile apm-PROJECT")
    s.add_argument("project")
    s = sub.add_parser("credentials", help="credential_process helper; prints credentials for the AWS CLI/SDKs")
    s.add_argument("project")
    sub.add_parser("mcp", help="run the MCP server on stdio")
    a = p.parse_args(argv)
    try:
        return globals()["cmd_" + a.cmd](a) or 0
    except ApmError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


def cmd_login(a):
    if a.url:
        _private_write(CLIENT_FILE, json.dumps({"url": a.url.rstrip("/")}) + "\n")
    if a.paste:
        key = getpass.getpass("API key (input hidden): ").strip()
        call("GET", "/api/whoami", key=key)
        _private_write(KEY_FILE, key + "\n")
    else:
        status, code, url = connect(0)
        if status != "connected":
            print(f"Approve this machine in the dashboard (opening {url}). Check the code matches: {code}", flush=True)
            status, code, url = connect(900, open_browser=False)
        if status != "connected":
            raise ApmError(f"connect request {status}; run `apm login` to try again")
    who = call("GET", "/api/whoami")
    print(f"Connected as {who['key']!r} (account {who['account']}). Key saved to {KEY_FILE}.")


def cmd_projects(a):
    items = projects(a.search)
    if a.json:
        print(json.dumps(items, indent=2))
        return
    if not items:
        print("No matching projects." if a.search else "No projects yet. Request access with `apm request`.")
    for item in items:
        print(f"{item['project']}  (use: apm use {item['project']} → --profile {profile_name(item['project'])})")
        for g in item["grants"]:
            print(f"  {g['grant']}: {', '.join(g['actions'])} on {', '.join(g['resources'])}")


def cmd_request(a):
    if a.grant and (a.action or a.resource):
        raise ApmError("use either --grant or --action/--resource, not both")
    if not a.grant and not a.action:
        raise ApmError("give --action (with --resource), or --grant")
    r = request(a.project, a.action, a.resource, a.reason, a.duration, [parse_grant(g) for g in a.grant] or None,
                a.replaces)
    print(f"Request #{r['id']} sent to the owner for approval.")
    if a.wait:
        return _finish(wait(r["id"], 1800))
    print(f"Check with `apm status {r['id']}` or block with `apm wait {r['id']}`.")


def cmd_remove(a):
    print(remove(a.project, a.grant, a.action, a.resource, a.reason)["message"])


def cmd_status(a):
    rows = [get_request(a.id)] if a.id else call("GET", "/api/requests" + (f"?project={a.project}" if a.project else ""))["requests"]
    if not rows:
        print("No requests.")
    for r in rows:
        if r.get("grants"):
            print(f"#{r['id']} {r['status']:<9} {r['project']:<16} {len(r['grants'])} grants"
                  + (f"  ({r['note']})" if r.get("note") else ""))
            for g in r["grants"]:
                print(f"    {g['sid']}{' ' + g['ended'] if g['ended'] else ''}: {_grant_line(g)}")
            continue
        print(f"#{r['id']} {r['status']:<9} {r['project']:<16} {_grant_line(r)}" + (f"  ({r['note']})" if r.get("note") else ""))


def _grant_line(g):
    return ", ".join(g["actions"]) + (f" on {', '.join(g['resources'])}" if g["resources"] != ["*"] else "")


def cmd_wait(a):
    return _finish(wait(a.id, a.timeout))


def _finish(r):
    if r["status"] == "pending":
        print(f"Request #{r['id']} is still pending.", file=sys.stderr)
        return 3
    print(f"Request #{r['id']} {r['status']}." + (f" Note: {r['note']}" if r.get("note") else ""))
    if r["status"] == "approved":
        print(f"Run `apm use {r['project']}`, then use `aws --profile {profile_name(r['project'])} ...`.")
        return 0
    return 1


def cmd_usage(a):
    report = usage(a.project)
    if a.json:
        print(json.dumps(report, indent=2))
        return
    if report.get("preparing"):
        print("AWS is still preparing the usage report; run this again in a minute.")
        return
    if not report["grants"]:
        print(f"{a.project} has no grants.")
    for g in report["grants"]:
        print(f"{g['grant']}: {_when(g['last_used'])}{'  UNUSED' if g['unused'] else ''}")
        for x in g["actions"]:
            scope = "" if x["per_action"] else " (service-level)"
            print(f"  {x['action']}: {_when(x['last_used'])}{scope}")
            if x.get("matched"):
                print(f"    matches tracked actions: {', '.join(x['matched'])}")
    print(report["note"])


def _when(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("last used %Y-%m-%d %H:%M UTC") if ts else "not used"


def cmd_use(a):
    profile = use(a.project)
    print(f"Profile {profile} is ready: aws --profile {profile} ...  (or AWS_PROFILE={profile})")


def cmd_credentials(a):
    print(json.dumps(fetch_credentials(a.project)))


def cmd_mcp(a):
    McpServer().run()


# ---------- MCP server (JSON-RPC 2.0 over stdio, newline-delimited) ----------

TOOLS = [
    {"name": "connect",
     "description": "Connect this machine to AWS Permissions when other tools say it isn't connected. Opens the "
                    "owner's dashboard in the browser, where they approve this machine; no keys are pasted. "
                    "Tell the user the code it returns so they can check it matches, then call again with "
                    "wait_seconds=120 until connected.",
     "inputSchema": {"type": "object", "properties": {
         "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 120}}}},
    {"name": "list_projects",
     "description": "List AWS projects (permission sets) the owner has approved, with their granted IAM actions and "
                    "resources. Use `search` to find a project that already allows something, e.g. 's3:GetObject', "
                    "a bucket name or a service like 'lambda'.",
     "inputSchema": {"type": "object", "properties": {
         "search": {"type": "string", "description": "Space-separated terms; all must match."}}}},
    {"name": "get_aws_credentials",
     "description": "Get AWS access for a project. Sets up the AWS profile apm-<project>, whose short-lived "
                    "credentials refresh automatically, and returns the profile name. The credentials themselves are "
                    "never shown. Then run AWS CLI/SDK commands with `--profile apm-<project>` or "
                    "`AWS_PROFILE=apm-<project>`.",
     "inputSchema": {"type": "object", "required": ["project"], "properties": {
         "project": {"type": "string"}}}},
    {"name": "request_permissions",
     "description": "Ask the owner to grant IAM permissions to a project; they approve or reject on their phone. "
                    "Request exactly what failed (from the AccessDenied message), with specific resource ARNs where "
                    "possible. A new project name creates that project on approval. IAM writes require a conditioned "
                    "workload grant. STS AssumeRole, Organizations, account, SSO and billing actions are blocked. iam:Get*, iam:List* and "
                    "iam:PassRole (for this deployment's agent roles) can. Run-as actions such as "
                    "lambda:UpdateFunctionCode on every resource, and CloudFormation stack writes on every stack, a "
                    "wildcard region or a stack with a stored service role, are refused: name the resources. Give either actions "
                    "(and resources) or grants, one per resource set, to ask for everything one task needs at once. "
                    "Afterwards call check_request with wait_seconds to wait for the decision.",
     "inputSchema": {"type": "object", "required": ["project", "reason"], "properties": {
         "project": {"type": "string", "description": "lowercase letters, digits and dashes, e.g. myapp"},
         "actions": {"type": "array", "items": {"type": "string"}, "description": "IAM actions, e.g. s3:GetObject"},
         "resources": {"type": "array", "items": {"type": "string"}, "description": "Resource ARNs (default *)"},
         "reason": {"type": "string", "description": "Why you need this, shown to the owner"},
         "duration": {"type": "string", "enum": ["1h", "3h", "1d", "1w", "permanent"],
                      "description": "How long you need it; the owner picks the final duration. Suggest the "
                                     "shortest that covers the task."},
         "grants": {"type": "array", "minItems": 1, "maxItems": 9,
                    "description": "Instead of actions/resources: what one task needs, one grant per resource set "
                                   "(e.g. read one bucket, write one table). The owner approves, times and revokes "
                                   "each grant separately.",
                    "items": {"type": "object", "required": ["actions"], "properties": {
                        "actions": {"type": "array", "items": {"type": "string"}},
                        "resources": {"type": "array", "items": {"type": "string"}},
                        "condition": {"type": "object",
                                      "description": "IAM condition for a workload role grant. See the aws-access skill."},
                        "duration": {"type": "string", "enum": ["1h", "3h", "1d", "1w", "permanent"]}}}},
         "replaces": {"type": "array", "items": {"type": "string"},
                      "description": "Grants of this project that the request supersedes, as list_projects names "
                                     "them (e.g. Req22, Req52g3). Approving it revokes them, so the role's policy "
                                     "stays under IAM's size limit."}}}},
    {"name": "remove_permissions",
     "description": "Drop access a project no longer needs. Takes effect at once, without approval, because it "
                    "only shrinks access; the owner is notified. Name one grant exactly as list_projects shows it, "
                    "then the exact actions or resources to drop from it, or neither to remove the whole grant. A "
                    "grant left with no actions or no resources ends.",
     "inputSchema": {"type": "object", "required": ["project", "grant", "reason"], "properties": {
         "project": {"type": "string"},
         "grant": {"type": "string", "description": "e.g. Req22 or Req52g3"},
         "actions": {"type": "array", "items": {"type": "string"}, "description": "Actions to drop, exactly as listed"},
         "resources": {"type": "array", "items": {"type": "string"}, "description": "Resource ARNs to drop, exactly as listed"},
         "reason": {"type": "string", "description": "Why it's no longer needed, shown to the owner"}}}},
    {"name": "check_request",
     "description": "Get the status of a permission request (pending, approved, rejected, revoked, expired). Set "
                    "wait_seconds (max 120) to wait for the owner's decision; call again if still pending.",
     "inputSchema": {"type": "object", "required": ["request_id"], "properties": {
         "request_id": {"type": "integer"},
         "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 120}}}},
    {"name": "project_usage",
     "description": "When each grant of a project was last used, from IAM Access Advisor (up to about 4 hours "
                    "late). per_action=false means AWS only reported the service's last use. Grants marked unused "
                    "haven't been used for 30 days.",
     "inputSchema": {"type": "object", "required": ["project"], "properties": {
         "project": {"type": "string"}}}},
    {"name": "list_requests",
     "description": "List recent permission requests, optionally for one project or status.",
     "inputSchema": {"type": "object", "properties": {
         "project": {"type": "string"},
         "status": {"type": "string", "enum": ["pending", "approved", "rejected", "revoked", "expired"]}}}},
]
PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]


class McpServer:
    def run(self):
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
                continue
            if not isinstance(msg, dict):
                self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
                continue
            if "id" not in msg or "method" not in msg:
                continue  # notifications and responses need no reply
            try:
                result = self.dispatch(msg["method"], msg.get("params") or {})
                self._send({"jsonrpc": "2.0", "id": msg["id"], "result": result})
            except UnknownMethod:
                self._send({"jsonrpc": "2.0", "id": msg["id"],
                            "error": {"code": -32601, "message": f"unknown method {msg['method']}"}})
            except Exception as e:  # keep serving: one bad request mustn't take the tools away
                self._send({"jsonrpc": "2.0", "id": msg["id"],
                            "error": {"code": -32603, "message": redact(f"internal error: {e}")}})

    def _send(self, msg):
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()

    def dispatch(self, method, params):
        if method == "initialize":
            asked = params.get("protocolVersion")
            return {"protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "aws-permissions", "version": VERSION},
                    "instructions": "Use these tools for all AWS access. Find a project with list_projects, then "
                                    "call get_aws_credentials and use the returned AWS profile. On AccessDenied, "
                                    "call request_permissions and wait with check_request."}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            return self.call_tool(params.get("name"), params.get("arguments") or {})
        raise UnknownMethod(method)

    def call_tool(self, name, args):
        try:
            handler = getattr(self, "tool_" + str(name), None)
            if handler is None:
                raise ApmError(f"unknown tool {name}")
            text = handler(**args)
            return {"content": [{"type": "text", "text": text}]}
        except Exception as e:  # e.g. an unreadable ~/.aws/config: report it, don't crash the server
            message = str(e) if isinstance(e, ApmError) else redact(f"{type(e).__name__}: {e}")
            return {"content": [{"type": "text", "text": f"Error: {message}"}], "isError": True}

    def tool_connect(self, wait_seconds=0):
        status, code, url = connect(max(0, min(int(wait_seconds), 120)))
        if status == "connected":
            return "Connected to AWS Permissions. You can use the other tools now."
        if status == "pending":
            return (f"Waiting for the owner to approve this machine at {url} (opened in the browser). Code: {code}. "
                    "Tell the user the code, then call connect again with wait_seconds=120.")
        return f"The connect request was {status}. Ask the user before trying again."

    def tool_list_projects(self, search=""):
        items = projects(search)
        if not items:
            return ("No matching projects. " if search else "No projects yet. ") + \
                   "Use request_permissions to ask the owner for access."
        return json.dumps({"projects": items, "next": "Call get_aws_credentials with a project to use it."}, indent=2)

    def tool_get_aws_credentials(self, project):
        profile = use(project)
        return (f"AWS profile `{profile}` is ready. Run AWS commands with `--profile {profile}` or "
                f"`AWS_PROFILE={profile}`. Credentials refresh automatically and are never displayed. "
                "If a call fails with AccessDenied, use request_permissions.")

    def tool_request_permissions(self, project, reason, actions=None, resources=None, duration=None, grants=None,
                                 replaces=None):
        r = request(project, list(actions or []), list(resources or []), reason, duration, grants, replaces)
        return (f"Request #{r['id']} sent to the owner. Call check_request with request_id={r['id']} and "
                "wait_seconds=120 to wait for the decision.")

    def tool_remove_permissions(self, project, grant, reason, actions=None, resources=None):
        return remove(project, grant, actions, resources, reason)["message"]

    def tool_check_request(self, request_id, wait_seconds=0):
        r = wait(request_id, max(0, min(int(wait_seconds), 120)))
        out = {k: r[k] for k in ("id", "project", "status", "actions", "resources", "note", "condition") if k in r}
        if r.get("expires_at"):
            out["expires_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["expires_at"]))
        if r.get("grants"):  # several: each ends (or was revoked) on its own
            out["grants"] = [{"grant": g["sid"], "actions": g["actions"], "resources": g["resources"],
                              **({"condition": g["condition"]} if "condition" in g else {}),
                              **({"ended": g["ended"]} if g["ended"] else {}),
                              **({"expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(g["expires_at"]))}
                                 if g["expires_at"] else {})} for g in r["grants"]]
        if r["status"] == "approved":
            out["next"] = f"Call get_aws_credentials with project={r['project']!r} (or reuse its profile) and retry."
        elif r["status"] == "pending":
            out["next"] = "Still waiting for the owner. Call check_request again with wait_seconds=120."
        return json.dumps(out, indent=2)

    def tool_project_usage(self, project):
        report = usage(project)
        if report.get("preparing"):
            return "AWS is still preparing the usage report. Call project_usage again in a minute."
        return json.dumps(report, indent=2)

    def tool_list_requests(self, project=None, status=None):
        from urllib.parse import urlencode
        q = urlencode({k: v for k, v in (("project", project), ("status", status)) if v})
        rows = call("GET", "/api/requests" + (f"?{q}" if q else ""))["requests"]
        return json.dumps(rows[:25], indent=2) if rows else "No requests."


if __name__ == "__main__":
    sys.exit(main())
