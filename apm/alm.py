"""APM's optional ALM test-stack CLI. See docs/alm.md before enabling the forced command."""
import argparse
import http.client
import json
import re
import secrets
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import closing

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config

from . import alm_stack as stack
from .alm_stack import REGION, Refused, require

HOST = "sts.us-east-1.amazonaws.com"
URL = "https://" + HOST + "/"
BODY = b"Action=GetCallerIdentity&Version=2011-06-15"
AUTH = (r"AWS4-HMAC-SHA256 Credential=ASIA[A-Z0-9]{16}/[0-9]{8}/us-east-1/sts/aws4_request, "
        r"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-apm-challenge, Signature=[0-9a-f]{64}")


def headers(challenge):
    return {"Host": HOST, "Content-Type": "application/x-www-form-urlencoded", "X-Apm-Challenge": challenge}


def sign(challenge):
    session = boto3.Session(profile_name="apm-alm-v9", region_name=REGION)
    creds = session.get_credentials().get_frozen_credentials()
    require(creds.token, "APM session required")
    req = AWSRequest(method="POST", url=URL, data=BODY, headers=headers(challenge))
    SigV4Auth(creds, "sts", REGION).add_auth(req)
    return [req.headers[k] for k in ("Authorization", "X-Amz-Date", "X-Amz-Security-Token")]


def verify(challenge, proof):
    auth, date, token = proof
    require(re.fullmatch(AUTH, auth) and re.fullmatch("[0-9]{8}T[0-9]{6}Z", date)
            and re.fullmatch("[A-Za-z0-9+/=]+", token), "invalid proof")
    # Reconstruct everything else here. No caller URLs, extra headers, redirects or unsigned audience.
    signed = {**headers(challenge), "Authorization": auth, "X-Amz-Date": date, "X-Amz-Security-Token": token}
    with closing(http.client.HTTPSConnection(HOST, timeout=5)) as conn:
        conn.request("POST", "/", BODY, signed)
        response = conn.getresponse()
        require(response.status == 200, "STS refused proof")
        result = ET.fromstring(response.read(16384)).find("{*}GetCallerIdentityResult")
        return {key: result.findtext("{*}" + key) for key in ("Arn", "Account", "UserId")}


def reject_s3_retry(response, **kwargs):
    # Botocore's S3 region redirector can probe HeadBucket and retry independently
    # of total_max_attempts. Stop before it sees a failure.
    require(response is not None and response[0].status_code == 200 and "Error" not in response[1],
            "template read failed")


def clients():
    # Freeze one temporary host identity for this entire invocation. Never refresh mid-operation.
    creds = boto3.Session(region_name=REGION).get_credentials().get_frozen_credentials()
    require(creds.token, "temporary runner session required")
    session = boto3.Session(aws_access_key_id=creds.access_key, aws_secret_access_key=creds.secret_key,
                            aws_session_token=creds.token, region_name=REGION)

    def client(name, endpoint, **options):
        return session.client(name, endpoint_url="https://" + endpoint,
                              config=Config(connect_timeout=3, read_timeout=8, retries={"total_max_attempts": 1},
                                            **options))

    def open_s3():
        s3 = client("s3", stack.S3_HOST, s3={"addressing_style": "virtual"})
        s3.meta.events.register_first("needs-retry.s3.GetObject", reject_s3_retry)
        return s3

    return (client("sts", HOST).get_caller_identity(), client("iam", "iam.amazonaws.com"),
            client("cloudformation", "cloudformation.us-east-1.amazonaws.com"), open_s3)


def read(stream, size=None):
    line = stream.readline(16384)
    require(line.endswith("\n"), "incomplete message")
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        raise Refused("invalid message") from None
    if size is None:
        require(isinstance(data, str), "invalid message")
    else:
        require(isinstance(data, list) and len(data) == size and all(isinstance(s, str) for s in data),
                "invalid message")
    return data


def send(stream, value):
    print(json.dumps(value), file=stream, flush=True)


def audience(operation, expected, operator, permit_sha256):
    operator.check(operation)
    require(stack.valid_digest(expected) and stack.valid_digest(permit_sha256))
    return f"apm-alm-v9-v2:{operation}:{expected}:{operator.scope}:{operator.caller_id}:{permit_sha256}:"


def serve(source, sink, operator):
    # Only the owner's per-key forced command supplies operator. Never take it from the wire.
    operation, expected, permit_sha256 = read(source, 3)
    prefix = audience(operation, expected, operator, permit_sha256)

    def authenticate(grant):
        challenge = prefix + secrets.token_hex(32)
        deadline = time.monotonic() + 60

        def fresh():
            return time.monotonic() < deadline

        send(sink, challenge)
        proof = read(source, 3)
        require(fresh() and stack.approval(operation, expected, operator) == grant, "expired challenge")
        caller = verify(challenge, proof)
        require(fresh() and stack.approval(operation, expected, operator) == grant, "expired challenge")
        return caller, *clients(), fresh

    status = stack.operate(operation, expected, operator, permit_sha256, authenticate)
    if not re.fullmatch("[A-Z_]+", status):
        raise RuntimeError("unconfirmed")
    send(sink, status)


def request(operation, expected):
    # A client-side pin for signing only. This file conveys no authority to the runner.
    pin = json.loads((stack.ROOT / "operator.json").read_bytes(), object_pairs_hook=stack.fields)
    require(isinstance(pin, dict) and set(pin) == {"scope", "caller_id", "permit_sha256"})
    operator = stack.Operator(pin["scope"], pin["caller_id"])
    permit_sha256 = pin["permit_sha256"]
    prefix = audience(operation, expected, operator, permit_sha256)
    with subprocess.Popen(["ssh", "-T", "-oBatchMode=yes", "-oClearAllForwardings=yes",
                           "-oStrictHostKeyChecking=yes", "-oIdentitiesOnly=yes",
                           "-oControlMaster=no", "-oControlPath=none", "apm-alm-v9"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        try:
            send(proc.stdin, [operation, expected, permit_sha256])
            challenge = read(proc.stdout)
            require(re.fullmatch(re.escape(prefix) + "[0-9a-f]{64}", challenge))
            send(proc.stdin, sign(challenge))
            # The owner may already have committed intent and sent the operation.
            # A missing or invalid reply cannot prove that it was refused.
            try:
                status = read(proc.stdout)
                require(proc.wait(timeout=5) == 0 and re.fullmatch("[A-Z_]+", status))
            except Refused as exc:
                raise RuntimeError("unconfirmed") from exc
            print(status)
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(prog="python -m apm.alm")
    sub = parser.add_subparsers(dest="mode", required=True)
    forced = sub.add_parser("serve")
    forced.add_argument("scope", choices=("requester", "cleanup"))
    forced.add_argument("caller_id")
    req = sub.add_parser("request")
    req.add_argument("operation", choices=("create", "status", "delete"))
    req.add_argument("manifest_sha256")
    args = parser.parse_args()
    try:
        if args.mode == "serve":
            signal.alarm(75)
            serve(sys.stdin, sys.stdout, stack.Operator(args.scope, args.caller_id))
        else:
            request(args.operation, args.manifest_sha256)
        return 0
    except Refused as exc:
        print(f"APM refused: {exc}", file=sys.stderr)
    except Exception:
        # Never log AWS exceptions, request headers, template contents or credentials.
        print("APM operation unconfirmed. Check status with a fresh permit.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
