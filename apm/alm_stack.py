"""Single-host owner runner for an approved ALM test stack. No grant or broker changes."""
import fcntl
import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

from botocore.exceptions import ClientError

from . import policy

ROOT = Path("/etc/apm-alm-v9")
STATE = Path("/var/lib/apm-alm-v9")
REGION = "us-east-1"
S3_HOST = f"s3.{REGION}.amazonaws.com"
DIRECT_LIMIT = 51200
TEMPLATE_LIMIT = 1024 * 1024
PROJECT = "alm-v9"
RUNNER = "apm-alm-v9-runner"
EXEC = "alm-v9-cfn-exec"
PROD = policy.Names("prod")


class Refused(Exception):
    """Only fixed diagnostics may cross the runner boundary."""


def require(ok, reason="invalid approval"):
    if not ok:
        raise Refused(reason)


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                         r"(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])", value))
    return datetime.fromisoformat(value)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fields(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def artifact(m):
    spec = m["template_s3"]
    require(isinstance(spec, dict) and set(spec) == {"bucket", "version_id"})
    bucket, version = spec["bucket"], spec["version_id"]
    require(isinstance(bucket, str) and 3 <= len(bucket) <= 63
            and re.fullmatch("[a-z0-9]+(-[a-z0-9]+)*", bucket)
            and not bucket.startswith(("sthree-", "amzn-s3-demo-"))
            and not re.search("-[0-9]{12}$", bucket)
            and not bucket.endswith(("-s3alias", "-op-s3", "-an")))
    require(isinstance(version, str) and re.fullmatch("[A-Za-z0-9._~+=/-]{1,1024}", version)
            and version.lower() != "null" and not version.startswith("/") and "//" not in version
            and {".", ".."}.isdisjoint(version.split("/")))
    key = f"alm-v9/{m['name']}/{m['template_sha256']}.json"
    url = f"https://{bucket}.{S3_HOST}/{key}?versionId={quote(version, safe='')}"
    require(len(url) <= 1024)
    return url, dict(Bucket=bucket, Key=key, VersionId=version, ExpectedBucketOwner=m["account"])


class Operator(NamedTuple):
    scope: str
    caller_id: str

    def check(self, operation):
        require(self.scope in ("requester", "cleanup") and valid_digest(self.caller_id), "invalid operator")
        require(operation in ("status", "delete") or (operation == "create" and self.scope == "requester"),
                "operation outside scope")


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def preservation(m, permit, start, end, issued, until):
    # Owner attestation after independent durable readback. Never accept it from the requester.
    try:
        raw = (ROOT / "preserved.json").read_bytes()
        receipt = json.loads(raw, object_pairs_hook=fields)
        require(digest(raw) == permit["receipt_sha256"])
        require(isinstance(receipt, dict) and set(receipt) == {
            "manifest_sha256", "intent_sha256", "create_token", "nonce", "read_back_at", "until"})
        require(receipt["manifest_sha256"] == permit["manifest_sha256"]
                and receipt["intent_sha256"] == m["intent_sha256"]
                and receipt["create_token"] == m["create_token"]
                and receipt["nonce"] == permit["nonce"])
        require(start <= stamp(receipt["read_back_at"]) <= issued
                and until <= stamp(receipt["until"]) <= min(end, start + timedelta(minutes=15)))
    except (OSError, ValueError, TypeError, RecursionError, Refused):
        raise Refused("invalid preservation receipt") from None


def approval(operation, expected, operator):
    operator.check(operation)
    raw = (ROOT / "manifest.json").read_bytes()
    require(digest(raw) == expected, "manifest mismatch")
    m = json.loads(raw, object_pairs_hook=fields)
    if m["kind"] == "ci":
        m.setdefault("minutes", 120)
    require(set(m) - {"template_s3"} == set("""
        account region project agent_id runner_id execution_id execution_arn boundary_arn boundary_id
        requester_id cleanup_id create_token intent_sha256
        boundary_version kind run_id approved_at expires_at minutes template_sha256 parameters
    """.split()))
    require(valid_digest(m["requester_id"]) and valid_digest(m["cleanup_id"])
            and m["requester_id"] != m["cleanup_id"], "invalid operators")
    require(operator.caller_id == m[operator.scope + "_id"], "wrong operator")
    require(isinstance(m["create_token"], str) and re.fullmatch("apm-[0-9a-f]{48}", m["create_token"])
            and valid_digest(m["intent_sha256"]), "invalid create intent")
    account = m["account"]
    require(re.fullmatch("[0-9]{12}", account) and m["region"] == REGION and m["project"] == PROJECT)
    require(m["execution_arn"] == f"arn:aws:iam::{account}:role/{EXEC}")
    require(re.fullmatch(f"arn:aws:iam::{account}:policy/[A-Za-z0-9/+=,.@_-]+", m["boundary_arn"]))
    require(m["kind"] in ("ci", "pb") and re.fullmatch("[A-Za-z0-9]+(-[A-Za-z0-9]+)*", m["run_id"]))
    m["name"] = f"alm-v9-{m['kind']}-{m['run_id']}"
    require(len(m["name"]) <= 128 and m["run_id"].lower() not in ("prod", "production"))
    start, end = stamp(m["approved_at"]), stamp(m["expires_at"])
    minutes = m["minutes"]
    require(type(minutes) is int and minutes > 0 and end - start == timedelta(minutes=minutes))
    if m["kind"] == "ci":
        # Keep the original expiry for status and cleanup of previously recorded runs.
        require(minutes == 120 or (operation in ("status", "delete") and 120 < minutes <= 180))
    require(start <= now() and operation in ("create", "status", "delete"))
    require(isinstance(m["parameters"], dict) and
            all(re.fullmatch("[A-Za-z0-9]+", k) and isinstance(v, str) for k, v in m["parameters"].items()))
    require(re.fullmatch("[0-9a-f]{64}", m["template_sha256"]))
    if "template_s3" in m:
        artifact(m)
    m["tags"] = {"alm:ephemeral": "true", "alm:run_id": m["run_id"], "alm:expires_at": m["expires_at"]}
    material = (ROOT / "permit.json").read_bytes()
    permit = json.loads(material, object_pairs_hook=fields)
    require(isinstance(permit, dict) and permit.get("operation") == operation, "wrong permit")
    keys = {"manifest_sha256", "operation", "issued_at", "until", "nonce", "caller_id", "scope"}
    if operation == "create":
        keys.add("receipt_sha256")
    require(set(permit) == keys)
    require(permit["caller_id"] == operator.caller_id and permit["scope"] == operator.scope, "wrong operator")
    require(permit["manifest_sha256"] == expected, "wrong permit")
    require(re.fullmatch("[0-9a-f]{32}", permit["nonce"]))
    issued, until = stamp(permit["issued_at"]), stamp(permit["until"])
    if operation == "create":
        require(until <= end and until <= start + timedelta(minutes=15), "launch expired")
        preservation(m, permit, start, end, issued, until)
    require(start <= issued <= now() < until <= issued + timedelta(minutes=15), "permit expired or premature")
    # Pin even a same-nonce replacement with a different issue time or deadline.
    return m, permit["nonce"], digest(material)


def identity(m, who, name, key):
    session = who["Arn"].split("/")[-1]
    require(who["Account"] == m["account"] and re.fullmatch(r"[\w+=,.@-]{2,64}", session, re.ASCII)
            and who["Arn"] == f"arn:aws:sts::{m['account']}:assumed-role/{name}/{session}"
            and who["UserId"] == m[key] + ":" + session, "wrong principal")


def check_roles(iam, m):
    account = m["account"]
    agent = iam.get_role(RoleName=policy.role_name(PROJECT, PROD))["Role"]
    require(agent["Arn"] == policy.role_arn(account, PROJECT, PROD) and agent["RoleId"] == m["agent_id"]
            and agent["PermissionsBoundary"]["PermissionsBoundaryArn"] == policy.boundary_arn(account, PROD)
            and agent["AssumeRolePolicyDocument"] == policy.agent_role_trust(account, PROD), "agent drift")
    role = iam.get_role(RoleName=EXEC)["Role"]
    require(role["Arn"] == m["execution_arn"] and role["RoleId"] == m["execution_id"]
            and role["PermissionsBoundary"]["PermissionsBoundaryArn"] == m["boundary_arn"], "role drift")
    trust, = role["AssumeRolePolicyDocument"]["Statement"]
    require(trust["Effect"] == "Allow" and trust["Action"] == "sts:AssumeRole"
            and trust["Principal"] == {"Service": "cloudformation.amazonaws.com"}, "trust drift")
    boundary = iam.get_policy(PolicyArn=m["boundary_arn"])["Policy"]
    require(boundary["Arn"] == m["boundary_arn"] and boundary["PolicyId"] == m["boundary_id"]
            and boundary["DefaultVersionId"] == m["boundary_version"], "boundary drift")


def describe(cfn, name):
    try:
        result = cfn.describe_stacks(StackName=name)
    except ClientError as exc:
        error = exc.response["Error"]
        if error["Code"] == "ValidationError" and error["Message"] == f"Stack with id {name} does not exist":
            return None
        raise
    stack, = result["Stacks"]
    return stack


def stack_id(m, value):
    prefix = f"arn:aws:cloudformation:{REGION}:{m['account']}:stack/{m['name']}/"
    require(value.startswith(prefix) and re.fullmatch("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}",
                                                     value[len(prefix):]), "wrong stack ID")
    return value


def owned(cfn, m, saved, token):
    stack = describe(cfn, saved or m["name"])
    require(stack is not None, "stack not yet confirmed")
    sid = stack_id(m, stack["StackId"])
    require((not saved or sid == saved) and stack["StackName"] == m["name"]
            and stack.get("RoleARN") == m["execution_arn"] and not stack.get("ParentId")
            and not stack.get("RootId") and fields([(t["Key"], t["Value"]) for t in stack["Tags"]]) == m["tags"],
            "stack drift")
    if not saved:
        # A timed-out CreateStack might have succeeded. Matching tags alone never prove ownership.
        pages = cfn.get_paginator("describe_stack_events").paginate(StackName=sid)
        require(any(e.get("ClientRequestToken") == token and e.get("StackId") == sid
                    and e.get("PhysicalResourceId") == sid and e.get("LogicalResourceId") == m["name"]
                    and e.get("ResourceType") == "AWS::CloudFormation::Stack"
                    and e.get("ResourceStatus") == "CREATE_IN_PROGRESS"
                    for page in pages for e in page["StackEvents"]), "unconfirmed create")
    return sid, stack["StackStatus"]


def create_template(m, open_s3, current):
    with (ROOT / "template").open("rb") as local:
        data = local.read(TEMPLATE_LIMIT + 1)
    require(0 < len(data) <= TEMPLATE_LIMIT and digest(data) == m["template_sha256"], "wrong template")
    body = data.decode("utf-8")
    if len(data) <= DIRECT_LIMIT:
        require("template_s3" not in m, "unexpected template reference")
        return {"TemplateBody": body}
    require("template_s3" in m, "missing template reference")
    url, request = artifact(m)
    with closing(open_s3()) as s3:
        current()
        result = s3.get_object(**request)
        with closing(result["Body"]) as stream:
            headers = result.get("ResponseMetadata", {}).get("HTTPHeaders", {})
            require(headers.get("x-amz-bucket-region", REGION) == REGION
                    and result.get("VersionId") == request["VersionId"]
                    and result.get("ContentLength") == len(data) and not result.get("ContentEncoding")
                    and stream.read(len(data) + 1) == data and stream.read(1) == b"", "wrong staged template")
    return {"TemplateURL": url}


def operate(operation, expected, operator, permit_sha256, authenticate):
    # A single persistent host. Never hold an open transaction across a remote write.
    database = (STATE / "runs.db").as_uri() + "?mode=rw"
    with (STATE / "lock").open("a") as lock, closing(sqlite3.connect(database, uri=True)) as db:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        grant = approval(operation, expected, operator)
        m, nonce, fingerprint = grant
        require(permit_sha256 == fingerprint, "permit mismatch")
        db.execute("CREATE TABLE IF NOT EXISTS runs (name TEXT PRIMARY KEY, manifest TEXT, token TEXT, id TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS used (nonce TEXT PRIMARY KEY)")

        def unused():
            require(not db.execute("SELECT 1 FROM used WHERE nonce=?", (nonce,)).fetchone(), "permit consumed")

        # Serialize admission through readback. A replay cannot start an STS exchange or probe live state.
        unused()
        name = m["name"]
        row = db.execute("SELECT manifest, token, id FROM runs WHERE name=?", (name,)).fetchone()
        if operation != "create":
            require(row and row[0] == expected, "no matching create intent")
            require(row[1] == m["create_token"], "create token mismatch")
        else:
            require(not row, "name already used")
            require(not db.execute("SELECT 1 FROM runs WHERE token=?", (m["create_token"],)).fetchone(),
                    "create token already used")
        caller, runner, iam, cfn, open_s3, fresh = authenticate(grant)

        def current():
            require(approval(operation, expected, operator) == grant and fresh(), "authorization changed or expired")

        current()
        identity(m, caller, policy.role_name(PROJECT, PROD), "agent_id")
        identity(m, runner, RUNNER, "runner_id")
        check_roles(iam, m)

        @contextmanager
        def authorize(recovered=None):
            current()
            unused()
            db.execute("INSERT INTO used VALUES (?)", (nonce,))
            if recovered:
                db.execute("UPDATE runs SET id=? WHERE name=?", (recovered, name))
            db.commit()
            # From here the operation may already have reached CloudFormation.
            # Failure to confirm its response is never a preflight refusal.
            try:
                yield
            except Refused as exc:
                raise RuntimeError("unconfirmed") from exc

        if operation == "create":
            require(describe(cfn, name) is None, "name already used")
            template = create_template(m, open_s3, current)
            # Name lookup and versioned fetch can outlast the initial role checks.
            current()
            check_roles(iam, m)
            token = m["create_token"]
            db.execute("INSERT INTO runs VALUES (?, ?, ?, NULL)", (name, expected, token))
            with authorize():
                # A slow commit can cross the deadline. Keep the reservation even if dispatch stops here.
                current()
                response = cfn.create_stack(StackName=name, RoleARN=m["execution_arn"], ClientRequestToken=token,
                                            **template, Capabilities=["CAPABILITY_NAMED_IAM"],
                                            Parameters=[dict(ParameterKey=k, ParameterValue=v)
                                                        for k, v in m["parameters"].items()],
                                            Tags=[dict(Key=k, Value=v) for k, v in m["tags"].items()])
                saved = stack_id(m, response["StackId"])
                # The create was already authorized. Record its response even if the permit just expired.
                db.execute("UPDATE runs SET id=? WHERE name=?", (saved, name))
                db.commit()
                _, status = owned(cfn, m, saved, token)
                return status

        _, token, saved = row
        sid, status = owned(cfn, m, saved, token)
        if not saved:
            current()
            sid, status = owned(cfn, m, sid, token)
        if operation == "delete":
            require(status in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE",
                               "ROLLBACK_FAILED", "DELETE_FAILED"), "not ready to delete")
        with authorize(None if saved else sid):
            if operation == "status":
                return status
            # As for create, a slow commit can outlast the permit or challenge.
            current()
            cfn.delete_stack(StackName=sid, RoleARN=m["execution_arn"], ClientRequestToken="apm-" + nonce)
            _, status = owned(cfn, m, sid, token)
            return status
