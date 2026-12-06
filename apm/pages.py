"""HTML for the owner web app. Server-rendered; static/app.js adds live refresh, in-page submits,
confirm dialogs, local times, offline handling, install help and push notification sign-up.

Screens: Requests (/, /requests/<id>, /connect/<code>: a list and a reading pane), Projects
(/projects, /usage) and Settings (/settings: notifications, agent keys, account). Every list leads with
what matters on a phone: project, reason and how risky the request is."""
import calendar
import hashlib
import html
import json
import re
import time

from . import policy, usage

e = html.escape

SERVICES = {
    "s3": "S3", "ec2": "EC2", "lambda": "Lambda", "dynamodb": "DynamoDB", "cloudfront": "CloudFront",
    "logs": "CloudWatch Logs", "cloudwatch": "CloudWatch", "sqs": "SQS", "sns": "SNS", "ecr": "ECR",
    "ecs": "ECS", "rds": "RDS", "route53": "Route 53", "acm": "Certificate Manager", "ssm": "Systems Manager",
    "secretsmanager": "Secrets Manager", "kms": "KMS", "cloudformation": "CloudFormation", "iam": "IAM",
    "sts": "STS", "apigateway": "API Gateway", "events": "EventBridge", "states": "Step Functions",
    "bedrock": "Bedrock", "athena": "Athena", "glue": "Glue", "kinesis": "Kinesis", "elasticloadbalancing": "ELB",
}

ICONS = {
    "requests": '<path d="M4 13h4l2 3h4l2-3h4M4 13V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v7M4 13v5a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-5"/>',
    "projects": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3h.1a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8v.1a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
}
TABS = [("/", "requests", "Requests"), ("/projects", "projects", "Projects"), ("/settings", "settings", "Settings")]

READ_VERBS = ("Get", "List", "Describe", "Head", "Lookup", "Search", "Query", "Scan", "Select", "View", "Check", "BatchGet")


def _icon(name):
    return (f'<svg class=icon viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" '
            f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</svg>')


def _head(app, title):
    from .web import ASSET_VERSION
    v = ASSET_VERSION
    stage = "" if app.s.stage == "prod" else f"[{app.s.stage}] "
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
            '<meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes">'
            '<meta name="apple-mobile-web-app-title" content="AWS Permissions">'
            # black-translucent: the page runs under the status bar and env(safe-area-inset-top) is real.
            # iOS 26 draws a blur about 40pt below the status bar; the stylesheet keeps text out of it.
            '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">'
            '<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">'
            '<meta name="theme-color" content="#09090b" media="(prefers-color-scheme: dark)">'
            '<meta name="color-scheme" content="light dark">'
            '<link rel="manifest" href="/manifest.webmanifest"><link rel="apple-touch-icon" href="/apple-touch-icon.png">'
            f'<link rel="icon" href="/icon-192.png"><title>{e(stage + title)} · AWS Permissions</title>'
            f'<link rel="stylesheet" href="/app.css?v={v}"><script src="/app.js?v={v}" defer></script></head>')


def _stage(app):
    return "" if app.s.stage == "prod" else f'<span class=stage title="Not production">{e(app.s.stage)}</span>'


def _flash(msg):
    if not msg:
        return ""
    return f'<p class="flash error" role="alert" tabindex="-1" id="flash">{e(msg)}</p>'


def _split(msg):
    """(error, toast): errors stay inline where they happened; anything else is a toast."""
    return (msg, "") if msg.startswith("Error") else ("", msg)


def state(app):
    """Call first in every page: (fingerprint, pending count) read before the body, so anything
    that changes while rendering shows up on the next poll (see web.state_version)."""
    from .web import state_version
    return state_version(app.store)


def layout(app, owner, active, title, body, state, msg="", heading=None, back=None, toast="", view=None):
    """The app shell. The body never scrolls: only <main> does (or, on Requests, its two panes), so
    the tab bar stays put on iOS (no position:fixed, no viewport units). From 900px the tabs are a
    sidebar. Elements marked data-live are replaced in place by the page script when something
    changes (see /poll); data-keep elements inside them survive. view: Requests passes its panes as
    the body, with their own title and messages; "list" or "item" says which one a phone shows."""
    version, pending = state
    if not view:
        error, toast = _split(msg) if msg else ("", toast)
    tabs = []
    for href, key, label in TABS:
        current = ' aria-current="page"' if key == active else ""
        count = f' <span class=count aria-label="{pending} waiting">{pending}</span>' if key == "requests" and pending else ""
        tabs.append(f'<a href="{href}"{current}>{_icon(key)}<span class=label>{label}</span>{count}</a>')
    if view:
        main = f'<main id=main class=inbox data-view="{view}">{body}</main>'
    else:
        crumb = f'<a class=back href="{e(back[0])}">{e(back[1])}</a>' if back else ""
        main = (f'<main id=main><div class=wrap>{crumb}<div class=titlebar><h1 data-live=title>{e(heading or title)}</h1>'
                f'{_stage(app)}</div><div id=flash-slot data-live=flash>{_flash(error)}</div>'
                f'<div data-live=page>{body}</div></div></main>')
    return (_head(app, title) + f'<body data-page="{e(active)}" data-pending="{pending}" '
            f'data-version="{version}" data-vapid="{e(app.s.vapid_public)}">'
            '<a class=skip href="#main">Skip to content</a>'
            '<header class=top><a class=brand href="/"><img src="/icon-192.png" alt="" width=24 height=24>'
            f'<span>AWS Permissions</span></a>{_stage(app)}</header>'
            '<div id=offline class=banner role=status hidden>You\'re offline. Nothing is saved until you\'re back.</div>'
            + main +
            f'<nav class=tabs aria-label="Sections" data-live=nav>{"".join(tabs)}</nav>'
            f'<div id=toast class=toast role=status>{e(toast)}</div>'
            '<dialog id=confirm class=confirm aria-labelledby=confirm-text><form method=dialog>'
            '<p id=confirm-text></p><div class=decide><button value=cancel type=submit>Cancel</button>'
            '<button value=ok type=submit id=confirm-ok class=primary>Confirm</button></div></form></dialog>'
            '</body></html>')


def _form(fields, label, cls="", confirm="", back="/", form_id=""):
    """A one-button form. form_id lets inputs elsewhere on the page join it (form="<id>")."""
    fields = {**fields, "back": back}
    hidden = "".join(f'<input type="hidden" name="{e(k)}" value="{e(str(v))}">' for k, v in fields.items())
    data = f' data-confirm="{e(confirm)}"' if confirm else ""
    ident = f' id="{e(form_id)}"' if form_id else ""
    return f'<form method="post" action="/action"{ident}{data}>{hidden}<button class="{cls}">{e(label)}</button></form>'


def _time(ts):
    if not ts:
        return ""
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    return f'<time datetime="{iso}">{time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))}</time>'


def _ends(ts):
    """When a grant ends, as a countdown the page script keeps current ("Ends in 2 h", then "Ended")."""
    word = "Ends" if ts > time.time() else "Ended"
    return f'<time data-ends datetime="{policy.iso(ts)}">{word} {time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))}</time>'


def _codes(items):
    return "".join(f"<li><code>{e(x)}</code></li>" for x in items)


def _service(action):
    prefix = action.split(":", 1)[0]
    return SERVICES.get(prefix, prefix)


def _plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def _verb(action):
    return action.split(":", 1)[1] if ":" in action else action


def _is_read(verb):
    return verb.startswith(READ_VERBS) and "*" not in verb and "?" not in verb


def _everything(resources):
    return "*" in resources


def risk(actions, resources):
    """How much a request (or grant) allows, as (level, label). Levels, worst first:
    full: a whole service (svc:*) or everything; broad: wildcard actions, writes on every resource,
    or IAM changes; write: specific write actions on named resources; read: read-only actions."""
    verbs = [_verb(a) for a in actions]
    if "*" in actions or any(v == "*" for v in verbs):
        level = "full"
    elif (any("*" in v or "?" in v for v in verbs) or any(a.startswith("iam:") and not _is_read(_verb(a)) for a in actions)
          or (_everything(resources) and not all(_is_read(v) for v in verbs))):
        level = "broad"
    elif all(_is_read(v) for v in verbs):
        level = "read"
    else:
        level = "write"
    return level, LABELS[level]


LABELS = {"read": "Read-only", "write": "Scoped write", "broad": "Broad", "full": "Full access"}
LEVELS = list(LABELS)


def _level_label(level):
    """Risk is a coloured dot and a word: the only colour on the page besides Approve and Reject."""
    return f'<span class="risk risk-{level}"><span class=dot aria-hidden="true"></span>{LABELS[level]}</span>'


def _risk_chip(actions, resources):
    return _level_label(risk(actions, resources)[0])


def _worst_chip(statements):
    """A project's label is its riskiest grant, each graded on its own: a read-everything grant
    next to a scoped write grant must not add up to a broad write."""
    return _level_label(worst_risk([{"actions": _list(s.get("Action", [])), "resources": _list(s.get("Resource", []))}
                                    for s in statements]))


def login_page(app, error="", next_path="/"):
    from urllib.parse import urlencode
    href = "/login" + ("?" + urlencode({"next": next_path}) if next_path != "/" else "")
    msg = f'<p class="flash error" role="alert">{e(error)}</p>' if error else ""
    deep = ("<p class=muted>Sign in to see the request you opened.</p>"
            if next_path.startswith(("/requests/", "/connect/")) else "")
    return (_head(app, "Sign in") + '<body data-page="login" class=center><main id=main><div class=signin>'
            '<img src="/icon-192.png" alt="" width=72 height=72>'
            f'<h1>AWS Permissions {_stage(app)}</h1>'
            '<p class=muted>Approve what your agents ask for.</p>' + msg + deep +
            f'<p><a class="button primary wide" href="{e(href)}">Sign in</a></p>'
            '</div></main></body></html>')


def error_page(app, text, back="/"):
    return (_head(app, "Problem") + '<body data-page="error" class=center><main id=main><div class=signin>'
            f'<h1>Something went wrong</h1><p class="flash error" role="alert">{e(text)}</p>'
            f'<p><a class="button wide" href="{e(back)}">Back to AWS Permissions</a></p></div></main></body></html>')


# ---------- requests: an inbox ----------
# A list of what needs a decision, and a reading pane. On wide screens both show side by side and
# the page script swaps the pane in place; on phones the list (/) and a request (/requests/<id>)
# are separate pages. Both URLs render the same two panes; data-view says which one a phone shows.

# The grants a request asks for (see policy.grants_of). Everything on the card is per grant.
grants_of = policy.grants_of


def worst_risk(grants):
    """A request is as risky as its riskiest grant, each graded on its own."""
    return max((risk(g["actions"], g["resources"])[0] for g in grants), key=LEVELS.index)


def _kinds(r, projects):
    """Small badges for what kind of request this is."""
    return ["New project"] if r["project"] not in projects else []


def _badges(labels):
    return "".join(f'<span class=badge>{e(x)}</span>' for x in labels)


def inbox(app, owner, st, msg="", item=None):
    """The Requests screen. item: None (the list), ("request", r) or ("connect", code)."""
    store = app.store
    requests, connects = store.list(), store.connects()
    projects = {r["project"] for r in requests if r["status"] in ("approved", "revoked", "expired")}  # as store.projects()
    pending = [r for r in requests if r["status"] == "pending"]
    error, toast = _split(msg)
    kind, it = item or (None, None)
    selected = f"req-{it['id']}" if kind == "request" else f"connect-{it}" if kind == "connect" else ""

    rows = [_connect_row(c, selected) for c in connects] + [_request_row(r, projects, selected) for r in pending]
    out = ['<p class="nudge" id="push-nudge" hidden><a href="/settings">Turn on notifications</a> to hear about '
           'new requests.</p>']
    if not item:
        out.append(f'<div id=flash-slot>{_flash(error)}</div>')
    if rows:
        out.append('<ul class=items aria-label="Waiting">' + "".join(rows) + "</ul>")
    else:
        out.append('<div class=empty><p><b>Nothing waiting.</b></p><p class=muted>New requests show up here.</p></div>')
    decided, before = decided_rows(requests, selected=selected)
    if decided:
        out.append(f'<details class=decided id=decided><summary>Decided</summary><ul class=items id=decided-list>'
                   f'{decided}{_more(before)}</ul></details>')

    if kind == "request":
        pane, title = request_pane(app, it, projects, error if item else ""), it["project"]
    elif kind == "connect":
        match = [c for c in connects if c["code"] == it]
        pane, title = connect_pane(match[0] if match else None, it, error), "Connect an agent"
    else:
        pane, title = ('<section class=pane data-live=pane data-id="" aria-label="Request">'
                       '<div class="pane-body pane-empty"><p class=muted>Select a request</p></div></section>'), "Requests"
    body = ('<div class=list-pane><div class=titlebar><h1 data-live=title>Requests</h1>' + _stage(app) + '</div>'
            f'<div data-live=list>{"".join(out)}</div></div>{pane}')
    return layout(app, owner, "requests", title, body, st, toast=toast, view="item" if item else "list")


def _request_row(r, projects, selected):
    rid = r["id"]
    current = ' aria-current="true"' if selected == f"req-{rid}" else ""
    return (f'<li><a class=item href="/requests/{rid}" id="req-{rid}"{current}><span class=item-top>'
            f'<b>{e(r["project"])}</b>{_badges(_kinds(r, projects))}{_level_label(worst_risk(grants_of(r)))}</span>'
            f'<span class=reason>{e(r["reason"])}</span></a></li>')


def _connect_row(c, selected):
    code = e(c["code"])
    current = ' aria-current="true"' if selected == f"connect-{c['code']}" else ""
    return (f'<li><a class=item href="/connect/{code}" id="connect-{code}"{current}><span class=item-top>'
            f'<b>{e(c["name"])}</b><span class=badge>Connect</span></span></a></li>')


DECIDED_PAGE = 10
DECIDED_RELOAD = 500  # most rows one reload of an already-loaded range returns
STATUS_WORDS = {"approved": "Approved", "rejected": "Rejected", "revoked": "Revoked", "expired": "Expired"}


def _status(r):
    """What happened to a decided request, and when: a request whose grants all expired is dated by
    when they ended, anything else by its decision."""
    if r["status"] == "expired":
        return "Expired", max(g["expires_at"] for g in grants_of(r))
    return STATUS_WORDS.get(r["status"], r["status"]), r["decided_at"]


def decided_rows(requests, before=None, selected="", since=None):
    """One page of decided requests, newest first, below request id `before`: (rows, next before).
    With `since`, every decided request from that id up instead (a range the page reloads)."""
    done = [r for r in requests if r["status"] != "pending" and (before is None or r["id"] < before)]
    page = [r for r in done if r["id"] >= since][:DECIDED_RELOAD] if since is not None else done[:DECIDED_PAGE]
    rows = []
    for r in page:
        current = ' aria-current="true"' if selected == f"req-{r['id']}" else ""
        word, when = _status(r)
        rows.append(f'<li><a class=item href="/requests/{r["id"]}" id="req-{r["id"]}"{current}><span class=item-top>'
                    f'<b>{e(r["project"])}</b><span class=state>{e(word)}{" " + _time(when) if r["status"] == "expired" else ""}</span></span>'
                    f'<span class=reason>{e(r["reason"])}</span></a></li>')
    return "".join(rows), (page[-1]["id"] if page and len(done) > len(page) else None)


def _more(before):
    return (f'<li class=more data-before="{before}"><button type=button class=quiet>Older</button></li>'
            if before else "")


def decided_page(app, before, since=None):
    """GET /decided?before=<id>[&since=<id>]: the next page of the Decided list, or a range already
    loaded, for the page script."""
    rows, nxt = decided_rows(app.store.list(), before, since=since)
    return {"html": rows + _more(nxt), "before": nxt}


# ----- the plain-English line for a grant -----

# CamelCase verbs that read as themselves when the action's object is the resource it names
# ("UpdateService" on a service). Anything else is "Write".
VERB_WORDS = {"Create": "Create", "Delete": "Delete", "Update": "Update", "Put": "Write", "Invoke": "Invoke",
              "Start": "Start", "Stop": "Stop", "Reboot": "Reboot", "Terminate": "Terminate", "Run": "Run",
              "Send": "Send", "Publish": "Publish", "Pass": "Pass", "Tag": "Tag", "Untag": "Untag",
              "Modify": "Change", "Restore": "Restore", "Attach": "Attach", "Detach": "Detach"}
# ARNs whose resource part is just a name, with no type in front.
BARE_NAMES = {"sqs": "queue", "sns": "topic"}


def _wild(text):
    return "*" in text or "?" in text


def _reads(verb):
    """Read-only, including wildcards that only cover reads (Get*, List*)."""
    return verb.rstrip("*?").startswith(READ_VERBS) if _wild(verb) else _is_read(verb)


def _where(arn):
    """(kind, phrase) for one resource: ("bucket", "bucket order-exports"), ("table", "every table
    matching orders-*"). Wildcards are always said."""
    parts = arn.split(":", 5)
    if len(parts) < 6 or not parts[5]:
        return "", f"resource {arn}"
    service, region, account, rest = parts[2], parts[3], parts[4], parts[5]
    if service == "s3":
        bucket, _, path = rest.partition("/")
        kind, name = "bucket", bucket
        extra = "" if not path or path == "*" else f" (every object matching {path})" if _wild(path) else f" ({path})"
    else:
        m = re.match(r"([A-Za-z][A-Za-z0-9-]*)[/:](.*)$", rest)
        kind, name, extra = (m.group(1), m.group(2), "") if m else (BARE_NAMES.get(service, "resource"), rest, "")
    if name in ("", "*"):
        phrase = f"every {kind}"
    elif _wild(name):
        phrase = f"every {kind} matching {name}"
    else:
        phrase = f"{kind} {name}"
    spread = [w for w, v in (("region", region), ("account", account)) if _wild(v)]
    return kind.lower(), phrase + extra + (f" in every {' and '.join(spread)}" if spread else "")


def _and(items):
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def plain(actions, resources):
    """One line a person can read, from a grant's actions and resources: "Read S3 bucket
    order-exports", "Update ECS service api", "Do anything in DynamoDB, on every resource". It never
    understates scope: wildcard actions, wildcard names and every resource are always said."""
    every = "*" in resources
    places = [] if every else [_where(r) for r in resources]
    kinds = {k for k, _ in places}
    services = {}
    for a in actions:
        service, _, verb = a.partition(":")
        services.setdefault(service, []).append(verb or "*")
    clauses = []
    for service, verbs in services.items():
        name = "AWS" if service == "*" else SERVICES.get(service, service)
        if "*" in verbs:
            clauses.append(("Do anything in", name, ""))
            continue
        reads = [v for v in verbs if _reads(v)]
        if len(reads) == len(verbs):
            word = "Read"
        elif reads:
            word = "Read and write"
        else:
            word = "Write"
            first = re.match(r"([A-Z][a-z]+)(\w*)$", verbs[0]) if len(verbs) == 1 else None
            if first and first.group(1) in VERB_WORDS and len(kinds) == 1 and first.group(2).lower().startswith(kinds.pop()):
                word = VERB_WORDS[first.group(1)]
        wild = [v for v in verbs if _wild(v)]
        clauses.append((word, name, f" (any {' or '.join(wild)} action)" if wild else ""))
    if every:
        where = ", on every resource"
    else:
        phrases = list(dict.fromkeys(p for _, p in places))  # bucket b and b/* read as one bucket
        if len(phrases) > 3:
            wide = [p for p in phrases if re.search(r"\bevery\b|[*?]", p)]  # every bucket, in every region, every object
            phrases = [f"{len(phrases)} resources" + (", including " + _and(wide) if wide else "")]
        listing = _and(phrases)
    if len(clauses) == 1 and clauses[0][0] != "Do anything in":
        word, name, wild = clauses[0]
        if every:
            return f"{word} {name}{wild}{where}"
        return f"{word} {name}{' ' if listing[0].isalpha() and not listing.startswith('every') else ' on '}{listing}{wild}"
    joined = " and ".join((w if i == 0 else w[0].lower() + w[1:]) + f" {n}{x}" for i, (w, n, x) in enumerate(clauses))
    return joined + (where if every else f" on {listing}")


def _scope_notes(actions, resources):
    notes = []
    for a in actions:
        verb = _verb(a)
        if verb == "*":
            notes.append(f"<code>{e(a)}</code> is every {e(_service(a))} action, including deletes.")
        elif _wild(verb):
            notes.append(f"<code>{e(a)}</code> matches several {e(_service(a))} actions.")
    if _everything(resources) and not all(_is_read(_verb(a)) for a in actions):
        notes.append("Applies to every resource in the account, not just this project's.")
    if policy.resource_policy_actions(actions):
        on = "every resource it covers" if _everything(resources) else "this resource" if len(resources) == 1 else "these resources"
        notes.append(f"Can grant anyone anything on {on}.")
    return notes


def _durations(name, selected, suggested=None, form="", ident="", limit_chars=None):
    """A duration picker (policy.DURATIONS). form: the id of the form it submits with."""
    opts = "".join(f'<option value="{h}"{" selected" if h == selected else ""}>{e(label)}'
                   f'{" (suggested)" if h == suggested else ""}</option>' for h, label in policy.DURATIONS.items())
    attrs = (f' form="{e(form)}"' if form else "") + (f' id="{e(ident)}"' if ident else "")
    if limit_chars is not None:
        attrs += f' data-limit-chars="{limit_chars}"'
    return f'<select name="{e(name)}"{attrs}>{opts}</select>'


def _grant_card(g, form="", project="", back="/", note=None):
    """One grant: the plain line and its risk, what it means, then the exact actions and ARNs. form:
    the Approve form's id while the request is pending, which the grant's duration picker joins.
    project: set once the request is approved, to give a grant still in force its own Extend and Revoke.
    note: the AI reviewer's note on this grant, if it left one."""
    actions, resources = g["actions"], g["resources"]
    notes = _scope_notes(actions, resources)
    heading = plain(actions, resources)
    if condition := g.get("condition"):
        values = condition.get("ArnEquals", {})
        path = resources[0].split(":role", 1)[-1]
        if any(a.lower() == "iam:createrole" for a in actions):
            heading = f"Create app roles under {path}"
        elif any(a.lower() == "iam:passrole" for a in actions):
            heading = f"Pass app roles under {path}"
        else:
            heading = f"Manage app roles under {path}"
        if arn := values.get("iam:PermissionsBoundary"):
            notes.append(f"Required boundary <code>{e(arn)}</code>.")
        if arns := values.get("iam:PolicyARN"):
            notes.append("Allowed managed policies " + _and([f"<code>{e(a)}</code>" for a in _list(arns)]) + ".")
        if services := condition.get("StringEquals", {}).get("iam:PassedToService"):
            notes.append("Can pass only to " + _and([f"<code>{e(s)}</code>" for s in _list(services)]) + ".")
    if form:
        suggested, name = g["suggested_hours"], "hours-%d" % g["n"]
        picker = _durations(name, suggested or 0, suggested, form, f"{form}-{name}", policy.time_limit_chars(g))
        lasts = f'<label class=lasts>For {picker}</label>'
    elif g["ended"] == "revoked":
        lasts = '<p class=lasts>Revoked</p>'
    elif g["expires_at"]:
        lasts = f'<p class=lasts>{_ends(g["expires_at"])}</p>'
    else:
        lasts = ""
    if project and not g["ended"]:
        lasts += f'<div class=controls>{_extend(project, g["sid"], back)}' + _form(
            {"op": "revoke", "project": project, "sid": g["sid"]}, "Revoke early" if g["expires_at"] else "Revoke",
            "danger small", f"Revoke this grant from {project}? Agents lose it within minutes.", back) + "</div>"
    return (f'<section class=grant><p class=grant-head><span class=plain>{e(heading)}</span>'
            f'{_level_label(risk(actions, resources)[0])}</p>'
            + ('<ul class=notes>' + "".join(f"<li>{n}</li>" for n in notes) + "</ul>" if notes else "")
            + f'<ul class=codes>{_codes(actions)}</ul><ul class=codes>{_codes(resources)}</ul>{_ai_note(note)}{lasts}</section>')


# ----- the AI reviewer's opinion: violet, labelled as the AI's, never as APM's risk or a decision -----

AI_VERDICTS = {"ok": "Looks OK", "narrow": "Suggests narrowing", "reject": "Suggests rejecting"}


def _suggested(v):
    out = ""
    for field, label in (("suggested_actions", "Narrower actions"), ("suggested_resources", "Narrower resources")):
        if v.get(field):
            out += f'<p class=ai-sub>{label}</p><ul class=codes>{_codes(v[field])}</ul>'
    return out


def ai_panel(r):
    """The AI reviewer's opinion of a request, or "No AI review" (no key, not reviewed yet, or an
    answer that couldn't be read). Every string from the model is escaped."""
    v = r.get("review")
    if not v:
        return '<p class="ai ai-none">No AI review</p>'
    return (f'<section class=ai aria-labelledby="ai-{r["id"]}"><p class=ai-head id="ai-{r["id"]}">'
            '<span class=ai-label>AI reviewer\'s opinion</span><span class=ai-sub>Advisory. You decide.</span></p>'
            f'<p><b>{e(AI_VERDICTS.get(v["verdict"], v["verdict"]))}.</b> {e(v.get("reason", ""))}</p>'
            f'{_suggested(v)}</section>')


def _ai_note(note):
    if not note:
        return ""
    return (f'<div class=ai-note><p><span class=ai-label>AI</span> {e(note.get("note", ""))}</p>'
            f'{_suggested(note)}</div>')


def _extend(project, sid, back):
    """Extend a grant: a new duration from now, or permanent."""
    return ('<form method="post" action="/action" class=extend>'
            + "".join(f'<input type="hidden" name="{k}" value="{e(v)}">'
                      for k, v in (("op", "extend"), ("project", project), ("sid", sid), ("back", back)))
            + f'<label class=sr-only for="extend-{e(sid)}">New duration from now</label>'
            + _durations("hours", 1, ident=f"extend-{sid}")
            + '<button class=small>Extend</button></form>')


def request_pane(app, r, projects, error=""):
    """An open request: what it asks for in plain words, per grant, then Details, then the decision."""
    rid, project = r["id"], r["project"]
    grants, pending = grants_of(r), r["status"] == "pending"
    events = app.store.events(rid)
    failed = any(ev["outcome"] != "applied" and rid in ev.get("targets", []) for ev in events)
    out = [f'<section class=pane data-live=pane data-id="req-{rid}" aria-labelledby=pane-title><div class=pane-body>'
           '<a class=back href="/">Requests</a>'
           f'<header class=pane-head><h2 id=pane-title>{e(project)}</h2>{_badges(_kinds(r, projects))}</header>'
           f'<p class=reason>{e(r["reason"])}</p>']
    if not pending:
        word, when = _status(r)
        out.append(f'<p class=status>{e(word)} {_time(when)}'
                   + (f'. {e(r["note"])}' if r.get("note") else "")
                   + ('. See it in <a href="/projects">Projects</a>.' if r["status"] == "approved" else "") + "</p>")
        out.append(f'<div id=flash-slot>{_flash(error)}</div>')
    approved = project if r["status"] == "approved" else ""
    out.append(ai_panel(r))
    notes = {x["grant"]: x for x in (r.get("review") or {}).get("grant_notes", [])} if len(grants) > 1 else {}
    out += [_grant_card(g, f"approve-{rid}" if pending else "", approved, f"/requests/{rid}", notes.get(g["n"]))
            for g in grants]
    if project not in projects and pending:
        out.append(f'<p class=note>Creates the project and its role <code>{e(policy.role_name(project))}</code>.</p>')
    held = app.store.approved(project) if pending else []
    if r.get("replaces"):
        out.append(_replaces(r, held, pending))
    shown = policy.live_grants(r) if approved else grants  # what IAM holds, once approved
    stmts = [policy.grant_statement(g) for g in shown]
    out.append(f'<details class=more id="details-{rid}"><summary>Details</summary><dl class=meta>'
               f'<dt>From</dt><dd>{e(r.get("requester") or "unknown")}</dd><dt>Asked</dt><dd>{_time(r["created_at"])}</dd>'
               f'<dt>Role</dt><dd><code>{e(policy.role_name(project))}</code></dd></dl>'
               f'<pre>{e(json.dumps(stmts[0] if len(stmts) == 1 else stmts, indent=2))}</pre>'
               f'{"" if failed else history(rid, events)}</details>')
    if failed:  # an IAM change for this request failed: say so up front
        out.append(history(rid, events))
    out.append("</div>")
    if pending:
        level = worst_risk(grants)
        wild = ", ".join(a for g in grants for a in g["actions"] if "*" in a)
        if not wild:
            wild = "workload role changes" if any(g.get("condition") for g in grants) else "every resource"
        confirm = f"Approve {LABELS[level].lower()} ({wild}) for {project}?" if level in ("full", "broad") else ""
        back = f"/requests/{rid}"
        # The same size check as at approval. With every grant permanent it's as small as it gets;
        # if that doesn't fit, no time limit will. Each time limit adds a fixed amount, so the page
        # script re-checks as the pickers change (data-size), starting from the agent's suggestions.
        smallest = policy.size(app.approval(r, {g["n"]: 0 for g in grants}, held)[2])
        too_big = policy.size_message(project, smallest)
        if too_big:
            out.append(_too_big(r, too_big, error, back))
            return "".join(out) + "</section>"
        timed = smallest + sum(policy.time_limit_chars(g) for g in grants if g["suggested_hours"])
        over = policy.size_message(project, timed)
        approve = _form({"op": "approve", "id": rid, "digest": r["digest"]}, "Approve", "approve", confirm, back,
                        form_id=f"approve-{rid}")
        approve = approve.replace(f' id="approve-{rid}"', f' id="approve-{rid}" data-size="{smallest}" '
                                  f'data-per-limit="{policy.CONDITION_CHARS}" data-limit="{policy.MAX_INLINE_POLICY_CHARS}" '
                                  f'data-policy="{e(policy.GRANTS_POLICY)} on role {e(policy.role_name(project))}"', 1)
        if over:
            approve = approve.replace('<button class="approve">', '<button class="approve" disabled>', 1)
        warn = _over_limits(over) if over else ""
        out.append(f'<div class=pane-actions><div id=flash-slot>{_flash(error)}</div>'
                   f'<p class="explain size-warn" id="size-{rid}"{"" if over else " hidden"}>{warn}</p><div class=decide>'
                   + approve
                   + _form({"op": "reject", "id": rid, "digest": r["digest"]}, "Reject", "reject", "", back)
                   + "</div></div>")
    return "".join(out) + "</section>"


def _replaces(r, held, pending):
    """The grants a request supersedes. While it's pending, what each one is, from what's approved now."""
    live = {g["sid"]: g for x in held for g in policy.live_grants(x)}
    items = []
    for x in r["replaces"]:
        ref = policy.parse_sid(x)
        mine = [g for g in live.values() if ref and policy.parse_sid(g["sid"])[0] == ref[0] and (g["sid"] == x or ref[1] is None)]
        what = "; ".join(plain(g["actions"], g["resources"]) for g in mine)
        link = f' <a href="/requests/{ref[0]}">#{ref[0]}</a>' if ref else ""
        line = e(what) if what else ("no longer granted" if pending else "")
        items.append(f'<li><code>{e(x)}</code>{link}{" " + line if line else ""}</li>')
    lead = "Approving revokes these first:" if pending else "Replaces:"
    return f'<section class=replaces><h3>Replaces</h3><p class=muted>{lead}</p><ul>{"".join(items)}</ul></section>'


def _over_limits(problem):
    """Approve is off until the chosen time limits fit (static/app.js words it the same way)."""
    return f"Too big with these time limits: {e(problem)}. Make a grant permanent to approve."


def _too_big(r, problem, error, back):
    """Instead of Approve: why it can't fit, and a rejection that tells the agent what to do."""
    rid = r["id"]
    note = (f"Request #{rid} is too big to approve: {problem}. Ask again with a smaller request: drop actions you don't need, merge "
            "grants on the same resources, or name the grants it supersedes with --replaces (see `apm projects`).")
    hidden = "".join(f'<input type="hidden" name="{k}" value="{e(str(v))}">'
                     for k, v in (("op", "reject"), ("id", rid), ("digest", r["digest"]), ("back", back)))
    return (f'<div class=pane-actions><div id=flash-slot>{_flash(error)}</div>'
            f'<form method="post" action="/action" class=too-big>{hidden}'
            f'<p class=explain><b>Too big to approve.</b> {e(problem[0].upper() + problem[1:])}.</p>'
            f'<label for="note-{rid}">Note for the agent</label>'
            f'<textarea id="note-{rid}" name=note rows=4 maxlength=500>{e(note)}</textarea>'
            f'<div class=decide><button type=button class=copy data-target="note-{rid}">Copy note</button>'
            '<button class=reject>Reject and tell the agent</button></div></form></div>')


def connect_pane(c, code, error=""):
    out = [f'<section class=pane data-live=pane data-id="connect-{e(code)}" aria-labelledby=pane-title>'
           '<div class=pane-body><a class=back href="/">Requests</a>']
    if not c:
        out.append('<div class=empty><p><b>This connect request is no longer waiting.</b></p><p class=muted>It was '
                   'approved, rejected or expired. Connect again from the agent.</p></div>'
                   f'<div id=flash-slot>{_flash(error)}</div></div></section>')
        return "".join(out)
    back = f"/connect/{c['code']}"
    out.append(f'<header class=pane-head><h2 id=pane-title>{e(c["name"])}</h2><span class=badge>Connect</span></header>'
               '<p class=reason>Approve if the agent shows this code.</p>'
               f'<p class=code>{e(c["code"])}</p><p class=muted>{_time(c["created_at"])}</p></div>'
               f'<div class=pane-actions><div id=flash-slot>{_flash(error)}</div><div class=decide>'
               + _form({"op": "approve_connect", "code": c["code"]}, "Approve", "approve", "", back)
               + _form({"op": "reject_connect", "code": c["code"]}, "Reject", "reject", "", back)
               + "</div></div></section>")
    return "".join(out)


# What each IAM change is called in a request's History: (done, attempted).
EVENT_LABELS = {"approve": ("Approved", "Approval"), "revoke": ("Revoked", "Revoke"),
                "sync_project": ("Re-applied", "Re-apply"), "remove_project": ("Project deleted", "Project deletion"),
                "expire": ("Expired", "Expiry"), "extend": ("Extended", "Extension"),
                "narrow": ("Narrowed", "Narrowing"), "remove": ("Removed by the agent", "Agent's removal")}


def history(rid, events):
    """The IAM changes made for this request, plus any change for another request that added or
    removed this one's grant (for example a re-apply after a failed revoke). See App.iam_change."""
    rows = []

    def mine(sids):  # this request's grants among some Sids: Req<rid>, or Req<rid>g<n> for one of several
        return {x for x in sids if (policy.parse_sid(x) or (None,))[0] == rid}
    for ev in events:
        done, tried = EVENT_LABELS.get(ev["op"], (ev["op"], ev["op"]))
        if rid in ev.get("targets", []):
            what = done if ev["outcome"] == "applied" else f'{tried} {ev["outcome"]}'
            if ev.get("detail"):
                what += f': {ev["detail"]}'
        elif ev["outcome"] != "applied" or mine(ev.get("previous_grants", [])) == mine(ev.get("grants", [])):
            continue  # another request's change that left this request's grants as they were
        else:
            added = mine(ev["grants"]) - mine(ev.get("previous_grants", []))
            what = f'Grant {"added" if added else "removed"} ({tried.lower()})'
        error = f'<br><span class=muted>{e(ev["error"])}</span>' if ev.get("error") else ""
        rows.append(f'<li><span><b>{e(what)}</b> <span class=muted>by {e(ev.get("actor") or "unknown")}</span>{error}</span>'
                    f'<span class=muted>{_time(ev["at"])}</span></li>')
    if not rows:
        return ""
    return '<section class=history><h3>History</h3><ul>' + "".join(rows) + "</ul></section>"


# ---------- projects ----------
# Each project leads with one line on what it can change and read, then its grants by service.
# Within a service, grants on the same resources with the same time limit share a row. A row's id
# comes from what it covers, not from grant ids, so it stays open (see app.js) across a removal.

def _svc(action):
    return "*" if action == "*" else action.split(":", 1)[0]


def _svc_name(service):
    return "everything" if service == "*" else SERVICES.get(service, service)


def _names(services):
    names = sorted(_svc_name(x) for x in services)
    return _and(names) if len(names) <= 4 else ", ".join(names[:3]) + f" and {len(names) - 3} more"


def project_summary(statements):
    """One line: what a project can change and what it can only read, by service."""
    changes, reads = set(), set()
    for s in statements:
        for a in _list(s.get("Action", [])):
            (reads if a != "*" and _reads(_verb(a)) else changes).add(_svc(a))
    if "*" in changes:
        return "Changes everything."
    reads -= changes
    out = ([f"Changes {_names(changes)}."] if changes else []) + ([f"Reads {_names(reads)}."] if reads else [])
    return " ".join(out) or "No access."


def row_id(project, service, resources, ends):
    """A row's id, from what it covers: service, resources (as a set) and time limit."""
    key = json.dumps([service, sorted(set(resources)), ends])
    return f"row-{project}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"


def service_rows(project, statements):
    """[(service, [row])]: each statement's actions split by service, then merged into rows of the same
    resources and time limit. A row is {"id", "actions", "resources", "ends", "parts": [(statement,
    its actions in this service)]}. Services sort by name, everything ("*") first."""
    services = {}
    for s in statements:
        resources, ends = _list(s.get("Resource", [])), policy.expiry(s)
        by_service = {}
        for a in _list(s.get("Action", [])):
            by_service.setdefault(_svc(a), []).append(a)
        for service, actions in by_service.items():
            rid = row_id(project, service, resources, ends)
            row = services.setdefault(service, {}).setdefault(
                rid, {"id": rid, "actions": [], "resources": list(dict.fromkeys(resources)), "ends": ends, "parts": []})
            row["actions"] += [a for a in actions if a not in row["actions"]]
            row["parts"].append((s, actions))
    order = sorted(services, key=lambda x: (x != "*", _svc_name(x).lower()))
    return [(x, list(services[x].values())) for x in order]


def _backing(store, s):
    """(request, live grant) behind an IAM statement: (None, None) for one APM didn't write (built
    in), (request, None) for a grant that ended but IAM still holds."""
    ref = policy.parse_sid(s.get("Sid", ""))
    req = store.get(ref[0]) if ref else None
    if not req:
        return None, None
    g = next((g for g in policy.live_grants(req) if g["sid"] == s.get("Sid")), None) if req["status"] == "approved" else None
    return req, g


def _ts(iso):
    return calendar.timegm(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")) if iso else 0


def _row(project, row, backing, flagged):
    """One row, closed: the plain line, its risk and time limit. Open: the exact actions and ARNs,
    each with Remove; each grant's why, who and when, with Extend and Revoke; the IAM statement."""
    actions, resources = row["actions"], row["resources"]
    sids = [s.get("Sid", "") for s, _ in row["parts"]]
    live = {sid: backing[sid][1] for sid in sids if backing[sid][1]}
    blocked = '<span class=badge>Blocked</span>' if any(sid in flagged for sid in sids) else ""
    ends = _ends(_ts(row["ends"])) if row["ends"] else ""
    out = [f'<li><details class=grant-row id="{row["id"]}"><summary><span class=plain>{e(plain(actions, resources))}</span>'
           f'<span class=line>{blocked}{_risk_chip(actions, resources)}{f"<span class=muted>{ends}</span>" if ends else ""}'
           '</span></summary><div class=grant-body>'
           + _removable(project, "action", actions, live) + _removable(project, "resource", resources, live)]
    for s, _ in row["parts"]:
        sid = s.get("Sid", "")
        req, g = backing[sid]
        if not req:
            out.append(f'<div class=why><p><span class=badge>built in</span> <code>{e(sid)}</code></p></div>')
            continue
        which = f" grant {g['n']}" if g and req.get("grants") else ""
        notes = "".join(f"<li>{e(x)}</li>" for x in flagged.get(sid, ()))
        controls = (_extend(project, sid, "/projects") if g else "") + _form(
            {"op": "revoke", "project": project, "sid": sid}, "Revoke early" if g and g["expires_at"] else "Revoke",
            "danger small", f"Revoke {sid} from {project}? Agents lose it within minutes.", "/projects")
        out.append(f'<div class=why><p>{e(req["reason"])} <a href="/requests/{req["id"]}">#{req["id"]}{which}</a></p>'
                   f'<p class=muted>{e(req.get("requester") or "unknown")}, {_time(req["created_at"])}</p>'
                   + (f"<ul class=notes>{notes}</ul>" if notes else "") + f'<div class=controls>{controls}</div></div>')
    stmts = [s for s, _ in row["parts"]]
    out.append(f'<details class=iam id="{row["id"]}-iam"><summary>IAM statement</summary>'
               f'<pre>{e(json.dumps(stmts[0] if len(stmts) == 1 else stmts, indent=2))}</pre></details></div></details></li>')
    return "".join(out)


def _removable(project, field, items, live):
    """A row's actions (or ARNs), each with Remove, which narrows every live grant on the row that
    holds it. A grant left with none ends, so the confirm says so."""
    out = []
    for x in items:
        holders = [g for g in live.values() if x in g[field + "s"]]
        if not holders:
            out.append(f"<li><code>{e(x)}</code></li>")
            continue
        sids = " ".join(g["sid"] for g in holders)
        ending = [g["sid"] for g in holders if len(g[field + "s"]) == 1]
        confirm = (f"Remove {x}? It's the last {field} of {_and(ending)}, so this revokes it." if ending
                   else f"Remove {x}? Agents lose it within minutes.")
        out.append(f'<li><code>{e(x)}</code>' + _form({"op": "narrow", "project": project, "sid": sids, field: x},
                                                       "Remove", "quiet small", confirm, "/projects") + "</li>")
    return f'<ul class="codes removable" aria-label="{field.capitalize()}s">{"".join(out)}</ul>'


def _details(app, project, synced, flagged):
    """Project details: warnings first, then the role and how to use it, Re-apply and Delete."""
    out = []
    if not synced:
        out.append("<p class=warn role=alert><b>IAM doesn't match your decisions.</b> An update failed; the grants "
                   "above may be wrong until you re-apply.</p>")
    if flagged:
        out.append('<p class=warn role=alert><b>Agents get no credentials for this project</b> until you '
                   f'revoke {_and(sorted(flagged))}: they would be refused if requested now.</p>')
    out.append(f'<dl class=meta><dt>Role</dt><dd><code>{e(policy.role_name(project))}</code></dd>'
               f'<dt>Account</dt><dd>{e(app.broker.account)}</dd><dt>Profile</dt><dd><code>apm-{e(project)}</code></dd></dl>')
    out.append(f'<p><a href="/usage?project={e(project)}">When was each grant last used?</a></p>')
    out.append('<div class=controls>'
               + _form({"op": "sync_project", "project": project}, "Re-apply decisions", "primary" if not synced else "small",
                       "", "/projects")
               + _form({"op": "remove_project", "project": project}, "Delete project", "danger small",
                       f"Delete project {project} and all its grants? Agents lose access within an hour.", "/projects")
               + "</div>")
    return (f'<details class=project-details id="project-{e(project)}-details"{" open" if not synced or flagged else ""}>'
            f'<summary>Project details</summary>{"".join(out)}</details>')


def projects_page(app, owner, msg=""):
    st, store, broker = state(app), app.store, app.broker
    projects = store.projects()
    out = []
    if not projects:
        out.append('<div class=empty><p><b>No projects yet.</b></p><p class=muted>A project is created the first '
                   'time you approve a request for it.</p></div>')
    else:
        out.append("<div class=rows>")
    for project in projects:
        grants = broker.grants(project)
        statements = grants["Statement"] if grants else []
        synced = broker.in_sync(project, store.approved(project))
        flagged = app.flagged(project, grants or policy.doc())
        # A flagged approval IAM never received (its write failed) still blocks credentials: list it
        # too, so it can be revoked.
        held = {s.get("Sid", "") for s in statements}
        shown = statements + [policy.grant_statement(g)
                              for r in store.approved(project)
                              for g in policy.live_grants(r) if g["sid"] in flagged and g["sid"] not in held]
        backing = {s.get("Sid", ""): _backing(store, s) for s in shown}
        warn = ('<span class=badge>IAM mismatch</span>' if not synced else "") + \
            ('<span class=badge>Credentials blocked</span>' if flagged else "")
        out.append(f'<details class="row project" id="project-{e(project)}"><summary>'
                   f'<span class=head><b>{e(project)}</b>{warn}{_worst_chip(statements) if statements else ""}</span>'
                   f'<span class=line>{e(project_summary(statements))}</span></summary>')
        for service, rows in service_rows(project, shown):
            out.append(f'<section class=service><h3>{e("All services" if service == "*" else _svc_name(service))}</h3>'
                       f'<ul class=grant-rows>{"".join(_row(project, r, backing, flagged) for r in rows)}</ul></section>')
        out.append(_details(app, project, synced, flagged) + "</details>")
    if projects:
        out.append("</div>")
    return layout(app, owner, "projects", "Projects", "".join(out), st, msg)


def _last_used(ts):
    return f"Last used {_time(ts)}" if ts else "Not used"


def _usage_action(a):
    where = "" if a["per_action"] else " (service-level: any action of this service)"
    matched = f'<br><span class=muted>Matched: {e(", ".join(a["matched"]))}</span>' if a.get("matched") else ""
    return (f'<li><span><code>{e(a["action"])}</code><br>'
            f'<span class=muted>{_last_used(a["last_used"])}'
            f'{where}</span>{matched}</span></li>')


def usage_page(app, owner, project, report, st):
    """When each grant of a project was last used, from IAM Access Advisor (read-only)."""
    out = [f'<p class=note>{e(report["note"])} Grants unused for {usage.UNUSED_DAYS} days are marked.</p>']
    if "error" in report:
        out.append(f'<p class="flash error" role=alert>AWS couldn\'t report usage: {e(report["error"])}</p>')
    elif report.get("preparing"):
        out.append('<div class=empty><p><b>AWS is still preparing the report.</b></p>'
                   f'<p class=muted>This takes up to a minute. <a href="/usage?project={e(project)}">Reload</a></p></div>')
    elif not report["grants"]:
        out.append("<p class=muted>No grants yet.</p>")
    for g in report.get("grants", []):
        unused = '<span class="badge unused">Unused</span>' if g["unused"] else ""
        n = (policy.parse_sid(g["grant"]) or (0, None))[1]
        why = (f'{e(g["reason"])} <a href="/requests/{g["request"]}">#{g["request"]}{f" grant {n}" if n else ""}</a>'
               if g["request"] else f'Grant <code>{e(g["grant"])}</code>')
        granted = (f", granted {_time(g['granted_at'])}" if g["granted_at"] else "") + \
            (f", ends {_time(g['expires_at'])}" if g["expires_at"] else "")
        out.append(f'<article class=card id="usage-{e(g["grant"])}"><p class=line>'
                   f'{_risk_chip([a["action"] for a in g["actions"]], g["resources"])}{unused}'
                   f'<span class=muted>{_last_used(g["last_used"])}</span></p>'
                   f'<ul class=list>{"".join(_usage_action(a) for a in g["actions"])}</ul>'
                   f'<p class=muted>{why}{granted}</p></article>')
    return layout(app, owner, "projects", f"Usage of {project}", "".join(out), st, back=("/projects", "Projects"))


# ---------- settings: notifications, keys, account ----------

def _device(ua):
    for name in ("iPhone", "iPad", "Android", "Macintosh", "Windows", "Linux"):
        if name in ua:
            browser = (" · Edge" if "Edg/" in ua else " · Chrome" if "Chrome/" in ua or "CriOS/" in ua
                       else " · Firefox" if "Firefox/" in ua or "FxiOS/" in ua else " · Safari" if "Safari/" in ua else "")
            return {"Macintosh": "Mac"}.get(name, name) + browser
    return ua[:40] or "device"


def _health(s):
    ok, bad = s.get("last_ok_at", 0), s.get("last_error_at", 0)
    if s.get("failures"):  # reset by the next success
        status = s.get("last_status") or "no response"
        return f'<span class=warn-text>Last notification failed (HTTP {e(str(status))}) {_time(bad)}</span>'
    if ok:
        return f"Last notified {_time(ok)}"
    return "No notifications sent yet"


def settings_page(app, owner, msg="", new_key=None):
    st, subs, keys = state(app), app.store.subscriptions(), app.store.keys()
    out = []
    if new_key:
        out.append('<section class="card new-key" aria-labelledby=new-key-t><h2 id=new-key-t>Copy your new key now</h2>'
                   "<p class=muted>It won't be shown again.</p>"
                   f'<p class=secret id=secret>{e(new_key)}</p><p><button id=copy-key data-target=secret class=primary>Copy key</button></p>'
                   "<p class=muted>Run <code>apm login --paste</code> on the agent's machine, or set "
                   "<code>APM_API_KEY</code>.</p></section>")
    # data-keep: this card is driven by the page script, so live refreshes leave it alone.
    out.append('<h2 class=section>Notifications</h2>'
               '<section class=card id=this-device data-keep aria-labelledby=push-status>'
               '<p id=push-status aria-live=polite>Checking notifications…</p>'
               '<div class=decide>'
               '<button id=push-enable class=primary hidden>Turn on notifications</button>'
               '<button id=push-test hidden>Send a test</button>'
               '<button id=push-disable class=danger hidden>Turn off</button>'
               '<button id=install-app hidden>Install app</button></div>'
               '<div id=install-ios class=steps hidden><p>Notifications need the Home Screen app: in Safari tap '
               '<b>Share</b>, then <b>Add to Home Screen</b>, and open it from there.</p></div>'
               '<div id=push-denied class=steps hidden><p id=push-denied-help></p></div>'
               '</section>')
    if not subs:
        out.append('<p class=muted>No devices yet.</p>')
    else:
        out.append('<ul class="list devices">')
        for s in subs:
            out.append(f'<li data-device="{e(s["pk"])}"><span><b>{e(_device(s["label"]))}</b>'
                       '<span class="badge this" hidden>This device</span>'
                       f'<br><span class=muted>{_health(s)}, added {_time(s["created_at"])}</span></span>'
                       + _form({"op": "delete_device", "pk": s["pk"]}, "Remove", "danger small",
                               "Stop notifications to this device?", "/settings") + "</li>")
        out.append("</ul>")
    out.append('<p class=muted>Request notifications show the project, request number and action count.</p>')

    out.append('<h2 class=section>Agent keys</h2>')
    if keys:
        out.append('<ul class=list>')
        for k in keys:
            out.append(f'<li><span><b>{e(k["name"])}</b> <code>{e(k["prefix"])}…</code><br>'
                       f'<span class=muted>{"Last used " + _time(k["last_used"]) if k["last_used"] else "Never used"}, '
                       f'created {_time(k["created_at"])}</span></span>'
                       + _form({"op": "delete_key", "pk": k["pk"]}, "Delete", "danger small",
                               f"Delete key {k['name']}? Agents using it stop working.", "/settings") + "</li>")
        out.append("</ul>")
    else:
        out.append('<p class=muted>No keys yet. Agents with the plugin connect themselves.</p>')
    out.append('<form method="post" action="/action" class=create><input type="hidden" name="op" value="create_key">'
               '<input type="hidden" name="back" value="/settings">'
               '<label for=key-name class=sr-only>New key name</label><div class=field>'
               '<input type="text" id=key-name name="name" placeholder="New key name, e.g. macbook" maxlength="40" required '
               'autocomplete=off autocapitalize=off>'
               '<button>Create key</button></div></form>'
               '<p class=muted>Keys let agents ask for access. They can never approve it.</p>')

    if app.reviewer:
        out.append(_ai_settings(app))
    out.append('<h2 class=section>Account</h2><section class=card>'
               f'<p><b>{e(owner)}</b><br><span class=muted>AWS account {e(app.broker.account)}, {e(app.broker.region)}</span></p>'
               '<form method=post action="/logout" data-native><button class=danger>Sign out</button></form></section>')
    return layout(app, owner, "settings", "Settings", "".join(out), st, msg)


def _ai_settings(app):
    """Settings → AI reviewer: paste a key (kept in SSM, never shown again), replace it or remove it."""
    try:
        on = bool(app.reviewer.key())
    except Exception as ex:  # SSM unreachable: say so, and still let the owner save or remove a key
        print(json.dumps({"event": "llm_key_read_failed", "error": type(ex).__name__}))
        on = None
    if on:
        status = (f'<p><b>On.</b> Each new request gets an advisory review from <code>{e(app.reviewer.model)}</code>. '
                  'The key is stored encrypted in SSM and is never shown again.</p>')
    elif on is None:
        status = "<p><b>Couldn't check the key.</b> SSM didn't answer; reload to try again.</p>"
    else:
        status = ('<p><b>Off.</b> Paste an API key for an Anthropic Messages endpoint to get a second opinion on '
                  'each new request. It\'s advice only: you still decide.</p>')
    form = ('<form method="post" action="/action" class=create><input type="hidden" name="op" value="save_llm_key">'
            '<input type="hidden" name="back" value="/settings">'
            '<label for=llm-key class=sr-only>API key</label><div class=field>'
            f'<input type="password" id=llm-key name="llm_key" placeholder="{"Replace the key" if on else "API key"}" '
            'maxlength="500" required autocomplete=off autocapitalize=off spellcheck=false>'
            '<button>Save key</button></div></form>')
    remove = _form({"op": "remove_llm_key"}, "Remove key", "danger small",
                   "Remove the AI reviewer's key? New requests get no AI review. SSM won't take a new key for "
                   "about 30 seconds after.", "/settings") if on is not False else ""
    return (f'<h2 class=section>AI reviewer</h2><section class=card>{status}{form}{remove}'
            '<p class=muted>Only the request and its project\'s existing grants are sent: never keys, '
            'sessions, who asked or other projects.</p></section>')


def _list(v):
    return v if isinstance(v, list) else [v]
