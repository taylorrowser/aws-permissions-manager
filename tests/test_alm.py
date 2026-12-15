"""Offline APM requester -> forced command -> signed STS and CloudFormation contracts."""
import fcntl
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.credentials import Credentials
from botocore.awsrequest import AWSResponse
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from apm import alm, policy
from apm import alm_stack as stack
from test_apm import ACCOUNT, FakeCloudFormation, WebCase, make_app

NAME = "alm-v9-ci-test-1"
ID = f"arn:aws:cloudformation:us-east-1:{ACCOUNT}:stack/{NAME}/" + "abcd1234-abcd-1234-abcd-" + "a" * 12
ROLE = f"arn:aws:iam::{ACCOUNT}:role/alm-v9-cfn-exec"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/alm-test"
START = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
TOKEN = "apm-" + "ed" * 24
INTENT = stack.digest(b"offline test run reservation and cleanup plan")
TEMPLATE = b'{"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Parameters":{"Kind":{"Type":"String"}}}'
AGENT = "apm-alm-v9"
REQUESTER = stack.Operator("requester", "b" * 64)
CLEANUP = stack.Operator("cleanup", "c" * 64)
BUCKET = "private-template-bucket"
VERSION = "v.1+/a_b-="
LARGE = TEMPLATE.ljust(115139)
KEY = f"alm-v9/{NAME}/{stack.digest(LARGE)}.json"
URL = f"https://{BUCKET}.s3.us-east-1.amazonaws.com/{KEY}?versionId=v.1%2B%2Fa_b-%3D"


def who(role, uid):
    return {"Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/apm-test", "UserId": uid + ":apm-test",
            "Account": ACCOUNT}


class GenericRefusalTests(WebCase):
    def test_no_alm_exception_for_stored_role_or_renewal(self):
        cfn = FakeCloudFormation()
        self.app, self.iam, self.sts = make_app(cfn=cfn)
        self.key = self.app.store.create_key("laptop")
        scope = ID.rsplit("/", 1)[0] + "/*"
        self.approve(self.request(["cloudformation:DeleteStack"], [scope], project="alm-v9"))
        self.assertEqual(self.api("POST", "/api/credentials", {"project": "alm-v9"})[0], 200)
        cfn.add(stack.REGION, NAME, ROLE)
        self.assertEqual(self.api("POST", "/api/credentials", {"project": "alm-v9"})[0], 403)
        self.assertEqual(self.api("POST", "/api/requests", dict(project="alm-v9", reason="cleanup",
                             actions=["cloudformation:DeleteStack"], resources=[scope]))[0], 400)
        self.assertEqual(self.api("POST", "/api/requests", dict(project="alm-v9", reason="pass",
                             actions=["iam:PassRole"], resources=[ROLE]))[0], 400)


class AlmTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.receipt = self.root / "preserved.json"
        (self.root / "runs.db").touch()
        self.clock = START
        self.enterContext(patch.multiple(stack, ROOT=self.root, STATE=self.root, now=lambda: self.clock))
        self.manifest = dict(account=ACCOUNT, region="us-east-1", project="alm-v9", agent_id="agent",
                             create_token=TOKEN, intent_sha256=INTENT,
                             requester_id=REQUESTER.caller_id, cleanup_id=CLEANUP.caller_id,
                             runner_id="runner", execution_id="execution", execution_arn=ROLE, boundary_arn=BOUNDARY,
                             boundary_id="policy", boundary_version="v1", kind="ci", run_id="test-1",
                             approved_at=START.isoformat(), expires_at=(START + timedelta(hours=2)).isoformat(),
                             minutes=120, parameters={"Kind": "ci"}, template_sha256=stack.digest(TEMPLATE))
        self.agent = dict(Arn=policy.role_arn(ACCOUNT, "alm-v9"), RoleId="agent",
                          AssumeRolePolicyDocument=policy.agent_role_trust(ACCOUNT),
                          PermissionsBoundary={"PermissionsBoundaryArn": policy.boundary_arn(ACCOUNT)})
        self.execution = dict(Arn=ROLE, RoleId="execution", PermissionsBoundary={"PermissionsBoundaryArn": BOUNDARY},
                              AssumeRolePolicyDocument=policy.doc(dict(Effect="Allow", Action="sts:AssumeRole",
                                                                       Principal={"Service": "cloudformation.amazonaws.com"})))
        self.iam = Mock()
        self.iam.get_role.side_effect = lambda RoleName: {"Role": {AGENT: self.agent, stack.EXEC: self.execution}[RoleName]}
        self.boundary = dict(Arn=BOUNDARY, PolicyId="policy", DefaultVersionId="v1")
        self.iam.get_policy.return_value = {"Policy": self.boundary}
        self.caller, self.runner = who(AGENT, "agent"), who(stack.RUNNER, "runner")
        self.tags = [dict(Key="alm:ephemeral", Value="true"), dict(Key="alm:run_id", Value="test-1"),
                     dict(Key="alm:expires_at", Value=self.manifest["expires_at"])]
        self.live = dict(StackName=NAME, StackId=ID, CreationTime=START, RoleARN=ROLE,
                         Tags=self.tags, StackStatus="CREATE_COMPLETE")
        self.cfn = Mock()
        self.s3 = Mock()
        self.open_s3 = Mock(return_value=self.s3)
        self.cfn.create_stack.return_value = {"StackId": ID}
        self.cfn.describe_stacks.return_value = {"Stacks": [self.live]}
        self.template = self.root / "template"
        self.template.write_bytes(TEMPLATE)
        self.counter = 0
        self.permit("create")

    def permit(self, op, operator=REQUESTER, **changes):
        self.counter += 1
        raw = json.dumps(self.manifest).encode()
        (self.root / "manifest.json").write_bytes(raw)
        self.sha = stack.digest(raw)
        self.op = op
        self.operator = operator
        grant = dict(operation=op, manifest_sha256=self.sha, issued_at=self.clock.isoformat(),
                     caller_id=operator.caller_id, scope=operator.scope,
                     until=(self.clock + timedelta(minutes=5)).isoformat(), nonce=f"{self.counter:032x}")
        grant.update(changes)
        if op == "create":
            receipt = dict(manifest_sha256=self.sha, intent_sha256=self.manifest.get("intent_sha256"),
                           create_token=self.manifest.get("create_token"), nonce=grant["nonce"],
                           read_back_at=START.isoformat(), until=(START + timedelta(minutes=10)).isoformat())
            self.receipt.write_bytes(json.dumps(receipt).encode())
            grant["receipt_sha256"] = stack.digest(self.receipt.read_bytes())
        self.install(grant)

    def install(self, grant):
        material = json.dumps(grant).encode()
        (self.root / "permit.json").write_bytes(material)
        self.pin = stack.digest(material)
        (self.root / "operator.json").write_text(json.dumps(dict(self.operator._asdict(), permit_sha256=self.pin)))

    def message(self):
        return json.dumps([self.op, self.sha, self.pin]) + "\n"

    def prefix(self):
        return f"apm-alm-v9-v2:{self.op}:{self.sha}:{self.operator.scope}:{self.operator.caller_id}:{self.pin}:"

    def call(self, fresh=lambda: True):
        def authenticate(grant):
            return self.caller, self.runner, self.iam, self.cfn, self.open_s3, fresh
        return stack.operate(self.op, self.sha, self.operator, self.pin, authenticate)

    def create(self):
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
        self.assertEqual(self.call(), "CREATE_COMPLETE")
        self.cfn.describe_stacks.side_effect = None

    def journal(self):
        with closing(sqlite3.connect(self.root / "runs.db")) as db:
            return db.execute("SELECT id FROM runs").fetchall(), db.execute("SELECT count(*) FROM used").fetchone()[0]

    def denied_before_challenge(self, forced, message=None):
        source = io.StringIO((message or self.message()) + '["auth","date","proof"]\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["apm", "serve", *forced]), patch.object(alm.signal, "alarm"), \
                patch.object(sys, "stdin", source), redirect_stdout(out), redirect_stderr(err), \
                patch.object(alm, "verify", return_value=self.caller) as verify, \
                patch.object(alm, "clients") as clients, \
                patch.dict(os.environ, SSH_ORIGINAL_COMMAND="serve requester " + REQUESTER.caller_id,
                           APM_CALLER_ID=REQUESTER.caller_id, APM_SCOPE="requester"):
            self.assertEqual(alm.main(), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(err.getvalue().startswith("APM refused: "), err.getvalue())
        verify.assert_not_called()
        clients.assert_not_called()

    def test_locked_owner_token_and_intent_required(self):
        for key, bad in (("create_token", [True, None, "", TOKEN[:-1], TOKEN + "a", TOKEN.upper(),
                                           TOKEN + "\n", "apm-" + "z" * 48, "apm-" + "d" * 32]),
                         ("intent_sha256", [None, "", [], INTENT[:-1], INTENT.upper(), INTENT + "0"])):
            for value in bad:
                with self.subTest(field=key, value=value), patch.dict(self.manifest, {key: value}):
                    self.permit("create")
                    self.denied_before_challenge(REQUESTER)
            with patch.dict(self.manifest):
                self.manifest.pop(key)
                self.permit("create")
                self.denied_before_challenge(REQUESTER)
        self.cfn.create_stack.assert_not_called()

    def test_receipt_required_and_pinned_before_challenge(self):
        grant = json.loads((self.root / "permit.json").read_bytes())
        original = self.receipt.read_bytes()
        self.receipt.rename(self.root / "held")
        self.denied_before_challenge(REQUESTER)
        self.receipt.write_bytes(original + b"\n")
        self.denied_before_challenge(REQUESTER)
        self.receipt.write_bytes(original)
        self.install({k: v for k, v in grant.items() if k != "receipt_sha256"})
        self.denied_before_challenge(REQUESTER)
        for bad in (b"null", b"{}", b"{", original.replace(b"{", b'{"nonce":"wrong",', 1)):
            self.receipt.write_bytes(bad)
            self.install(dict(grant, receipt_sha256=stack.digest(bad)))
            self.denied_before_challenge(REQUESTER)
        self.cfn.create_stack.assert_not_called()

    def test_receipt_cannot_authorize_other_intent_or_window_even_if_rehashed(self):
        grant = json.loads((self.root / "permit.json").read_bytes())
        original = json.loads(self.receipt.read_bytes())
        for key, bad in dict(manifest_sha256="a" * 64, intent_sha256="a" * 64, create_token="apm-" + "a" * 48,
                             nonce="a" * 32, extra=True, read_back_at=(START + timedelta(seconds=1)).isoformat(),
                             until=START.isoformat()).items():
            with self.subTest(field=key):
                raw = json.dumps(dict(original, **{key: bad})).encode()
                self.receipt.write_bytes(raw)
                self.install(dict(grant, receipt_sha256=stack.digest(raw)))
                self.denied_before_challenge(REQUESTER)
        for key, t in (("read_back_at", -1), ("until", 299), ("until", 901)):
            raw = json.dumps(dict(original, **{key: (START + timedelta(seconds=t)).isoformat()})).encode()
            self.receipt.write_bytes(raw)
            self.install(dict(grant, receipt_sha256=stack.digest(raw)))
            self.denied_before_challenge(REQUESTER)
        self.cfn.create_stack.assert_not_called()

    def test_receipt_withdrawn_during_staging_stops_before_commit(self):
        self.stage()
        def withdraw(**kwargs):
            self.receipt.rename(self.root / "held")
            return self.s3.get_object.return_value
        self.s3.get_object.side_effect = withdraw
        with self.assertRaisesRegex(stack.Refused, "invalid preservation receipt"):
            self.call()
        self.iam.get_policy.assert_called_once()
        self.assertEqual(self.journal(), ([], 0))
        self.cfn.create_stack.assert_not_called()

    def test_authority_drift_during_staging_prevents_creation(self):
        self.stage()
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
        def change(**kwargs):
            self.boundary["DefaultVersionId"] = "v2"
            return self.s3.get_object.return_value
        self.s3.get_object.side_effect = change
        with self.assertRaisesRegex(stack.Refused, "boundary drift"):
            self.call()
        self.assertEqual(self.journal(), ([], 0))
        self.cfn.create_stack.assert_not_called()

    def after_commit(self, action):
        class Cut(sqlite3.Connection):
            def commit(db):
                super().commit()
                action()
        return patch.object(stack.sqlite3, "connect", partial(sqlite3.connect, factory=Cut))

    def test_receipt_changed_at_commit_burns_intent_without_submission(self):
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
        with self.after_commit(lambda: self.receipt.write_bytes(self.receipt.read_bytes() + b"\n")), \
                self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            self.call()
        self.assertEqual(self.journal(), ([(None,)], 1))
        self.permit("create")
        self.denied_before_challenge(REQUESTER)
        self.cfn.create_stack.assert_not_called()

    def test_expiry_at_commit_blocks_dispatch(self):
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
        def expire():
            self.clock += timedelta(minutes=5)
        with self.after_commit(expire), self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            self.call()
        self.assertEqual(self.journal(), ([(None,)], 1))
        self.cfn.create_stack.assert_not_called()

    def test_reservation_precedes_create_and_token_cannot_move_to_new_name(self):
        locked = (self.root / "manifest.json").read_bytes()
        def lost(**request):
            with closing(sqlite3.connect(self.root / "runs.db")) as db:
                self.assertEqual(db.execute("SELECT * FROM runs").fetchall(),
                                 [(NAME, stack.digest(locked), TOKEN, None)])
            self.assertEqual(self.journal(), ([(None,)], 1))
            self.assertEqual(request["ClientRequestToken"], json.loads(locked)["create_token"])
            raise TimeoutError
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = lost
        with self.assertRaises(TimeoutError):
            self.call()
        self.manifest.update(run_id="another", intent_sha256="d" * 64)
        self.permit("create")
        self.denied_before_challenge(REQUESTER)
        with self.assertRaisesRegex(stack.Refused, "token already used"):
            self.call()
        self.assertEqual(self.journal(), ([(None,)], 1))
        self.cfn.create_stack.assert_called_once()

    def lost_reply_after_expiry(self):
        token = json.loads(self.receipt.read_bytes())["create_token"]
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        self.clock += timedelta(days=1)
        self.receipt.rename(self.root / "held")
        self.template.rename(self.root / "unavailable")
        self.cfn.describe_stacks.side_effect = None
        event = dict(PhysicalResourceId=ID, StackId=ID, LogicalResourceId=NAME, ClientRequestToken=token,
                     ResourceType="AWS::CloudFormation::Stack", ResourceStatus="CREATE_IN_PROGRESS")
        self.cfn.get_paginator.return_value.paginate.return_value = [{"StackEvents": [event]}]

    def test_lost_reply_recovered_from_owner_token_after_receipt_loss_and_expiry(self):
        self.lost_reply_after_expiry()
        self.permit("status", CLEANUP)
        try:
            self.assertEqual(self.call(), "CREATE_COMPLETE")
        except stack.Refused as exc:
            self.fail(f"independent recovery refused: {exc}")
        self.receipt.write_bytes(b"{")
        self.permit("delete", CLEANUP)
        self.call()
        self.assertEqual(self.journal(), ([(ID,)], 3))
        self.cfn.delete_stack.assert_called_once_with(StackName=ID, RoleARN=ROLE, ClientRequestToken=ANY)
        self.cfn.create_stack.assert_called_once()

    def test_wrong_journal_token_cannot_be_used_for_recovery(self):
        self.create()
        with closing(sqlite3.connect(self.root / "runs.db")) as db:
            db.execute("UPDATE runs SET token=?", ("apm-" + "a" * 48,))
            db.commit()
        self.permit("delete", CLEANUP)
        self.denied_before_challenge(CLEANUP)
        self.cfn.delete_stack.assert_not_called()

    def test_two_forced_keys_cannot_spend_each_others_permits(self):
        self.denied_before_challenge(CLEANUP)
        self.denied_before_challenge(stack.Operator("requester", "d" * 64))
        for unlisted in (stack.Operator("requester", "d" * 64), stack.Operator("requester", CLEANUP.caller_id)):
            self.permit("create", unlisted)
            self.denied_before_challenge(unlisted)
        self.permit("create")
        self.create()
        count = 1
        for operation in ("status", "delete"):
            for owner, other in ((REQUESTER, CLEANUP), (CLEANUP, REQUESTER)):
                with self.subTest(operation=operation, owner=owner.scope):
                    self.permit(operation, owner)
                    self.denied_before_challenge(other)
                    self.denied_before_challenge(stack.Operator(owner.scope, other.caller_id))
                    self.assertEqual(self.journal(), ([(ID,)], count))
                    self.call()
                    count += 1
                    self.denied_before_challenge(owner)
                    self.assertEqual(self.journal(), ([(ID,)], count))

    def test_cleanup_cannot_create_even_with_matching_permit(self):
        self.permit("create", CLEANUP)
        self.denied_before_challenge(CLEANUP)
        self.denied_before_challenge(REQUESTER)
        with self.assertRaisesRegex(stack.Refused, "outside scope"):
            self.call()
        with patch.object(alm.subprocess, "Popen") as spawn, self.assertRaisesRegex(stack.Refused, "outside scope"):
            alm.request("create", self.sha)
        spawn.assert_not_called()
        self.cfn.create_stack.assert_not_called()

    def test_manifest_must_bind_two_distinct_key_digests(self):
        for key in ("requester_id", "cleanup_id"):
            for bad in (None, True, [], "", "user", "x" * 64, "A" * 64, "d" * 63, "d" * 65,
                        "d" * 64 + "\n", REQUESTER.caller_id if key == "cleanup_id" else CLEANUP.caller_id):
                with self.subTest(key=key, bad=bad), patch.dict(self.manifest, {key: bad}):
                    self.permit("create")
                    self.denied_before_challenge(REQUESTER)
            with patch.dict(self.manifest):
                self.manifest.pop(key)
                self.permit("create")
                self.denied_before_challenge(REQUESTER)
        self.permit("create")
        self.create()

    def test_invalid_or_legacy_bindings_stop_before_exchange(self):
        grant = json.loads((self.root / "permit.json").read_bytes())
        for change in (dict(scope="cleanup"), dict(caller_id=CLEANUP.caller_id), dict(caller_id=None),
                       dict(caller_id="b" * 63), dict(scope=["requester"]), dict(scope="admin"),
                       dict(caller_id="d" * 64), dict(extra=True)):
            with self.subTest(fields=list(change)):
                self.install(dict(grant, **change))
                self.denied_before_challenge(REQUESTER)
        for absent in ({"scope"}, {"caller_id"}, {"scope", "caller_id"}):
            self.install({k: v for k, v in grant.items() if k not in absent})
            self.denied_before_challenge(REQUESTER)
        self.install(grant)
        for frame in ([self.op, self.sha], [self.op, self.sha, self.pin, *REQUESTER],
                      [self.op, self.sha, "0" * 64], [self.op, self.sha, ""]):
            self.denied_before_challenge(REQUESTER, json.dumps(frame) + "\n")
        self.denied_before_challenge(stack.Operator("requester", ""))
        self.create()

    def test_forced_command_required_and_request_cannot_select_identity(self):
        for args in (["serve"], ["serve", "requester"], ["serve", "admin", REQUESTER.caller_id],
                     ["request", "create", self.sha, *REQUESTER]):
            with patch.object(sys, "argv", ["apm", *args]), redirect_stderr(io.StringIO()), \
                    patch.object(alm, "serve") as serve, patch.object(alm, "request") as request, \
                    self.assertRaises(SystemExit) as stopped:
                alm.main()
            self.assertEqual(stopped.exception.code, 2)
            serve.assert_not_called()
            request.assert_not_called()
        for change in (dict(scope="other"), dict(caller_id=""), dict(permit_sha256=".*"), dict(extra="x")):
            pin = dict(REQUESTER._asdict(), permit_sha256=self.pin)
            (self.root / "operator.json").write_text(json.dumps({**pin, **change}))
            with patch.object(alm.subprocess, "Popen") as spawn, self.assertRaises(stack.Refused):
                alm.request("create", self.sha)
            spawn.assert_not_called()

    def test_same_nonce_replacement_before_and_after_sts(self):
        for phase in ("challenge", "proof"):
            with self.subTest(phase=phase):
                self.permit("create")
                source = io.StringIO(self.message() + '["auth","date","proof"]\n')
                def replace(*args):
                    grant = json.loads((self.root / "permit.json").read_bytes())
                    self.install(dict(grant, until=(self.clock + timedelta(minutes=6)).isoformat()))
                    return self.caller
                with patch.object(alm, "send", side_effect=replace if phase == "challenge" else None), \
                        patch.object(alm, "verify", side_effect=replace) as verify, patch.object(alm, "clients") as clients:
                    clients.side_effect = AssertionError("runner session opened on replaced permit")
                    with self.assertRaisesRegex(stack.Refused, "expired challenge"):
                        alm.serve(source, io.StringIO(), REQUESTER)
                    self.assertEqual(verify.call_count, int(phase == "proof"))
                    clients.assert_not_called()
                self.assertEqual(self.journal(), ([], 0))
        self.create()

    def test_challenge_expires_during_exchange(self):
        for before, after, calls in ((60, 60, 0), (59, 60, 1)):
            source = io.StringIO(self.message() + '["auth","date","proof"]\n')
            with self.subTest(before=before), patch.object(alm.time, "monotonic", side_effect=[0, before, after]), \
                    patch.object(alm, "verify", return_value=self.caller) as verify, patch.object(alm, "clients") as clients:
                clients.side_effect = AssertionError("runner session opened on expired proof")
                with self.assertRaisesRegex(stack.Refused, "expired challenge"):
                    alm.serve(source, io.StringIO(), REQUESTER)
                self.assertEqual(verify.call_count, calls)
                clients.assert_not_called()
                self.assertEqual(self.journal(), ([], 0))

    def test_changed_deadline_cannot_authorize_submission(self):
        self.create()
        self.permit("delete", CLEANUP)
        def replace(**kwargs):
            grant = json.loads((self.root / "permit.json").read_bytes())
            self.install(dict(grant, until=(self.clock + timedelta(minutes=6)).isoformat()))
            return {"Stacks": [self.live]}
        self.cfn.describe_stacks.side_effect = replace
        with self.assertRaisesRegex(stack.Refused, "authorization changed"):
            self.call()
        self.assertEqual(self.journal(), ([(ID,)], 1))
        self.cfn.delete_stack.assert_not_called()

    def test_signed_proof_binds_forced_operator_scope_and_exact_permit(self):
        self.create()
        self.permit("status", CLEANUP)
        self.fake_sts()
        challenge = self.prefix() + "a" * 64
        # Hold the challenge random and signing second constant to isolate each binding.
        original = json.loads((self.root / "permit.json").read_bytes())
        revised = dict(original, until=(self.clock + timedelta(minutes=6)).isoformat())
        changed = stack.digest(json.dumps(revised).encode())
        for wrong in (challenge.replace(CLEANUP.caller_id, REQUESTER.caller_id),
                      challenge.replace("cleanup", "requester"), challenge.replace(self.pin, changed),
                      challenge[:-1] + "f"):
            source = io.StringIO(self.message() + json.dumps(alm.sign(wrong)) + "\n")
            out = io.StringIO()
            with patch.object(alm.secrets, "token_hex", return_value="a" * 64), patch.object(alm, "clients") as clients:
                clients.side_effect = AssertionError("runner session opened on mismatched proof")
                with self.assertRaisesRegex(stack.Refused, "STS refused proof"):
                    alm.serve(source, out, CLEANUP)
                clients.assert_not_called()
            self.assertEqual(json.loads(out.getvalue()), challenge)
            self.assertEqual(self.journal(), ([(ID,)], 1))
        self.call()
        self.permit("status", REQUESTER, nonce=original["nonce"])
        self.denied_before_challenge(REQUESTER)

    def test_independent_recovery_rejects_rebinding_and_midflight_takeover(self):
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        self.clock += timedelta(days=1)
        self.template.rename(self.root / "unavailable")
        alternate = stack.Operator("cleanup", "d" * 64)
        with patch.dict(self.manifest, cleanup_id=alternate.caller_id):
            self.permit("delete", alternate)
            self.denied_before_challenge(alternate)
        event = dict(PhysicalResourceId=ID, StackId=ID, LogicalResourceId=NAME,
                     ResourceType="AWS::CloudFormation::Stack", ResourceStatus="CREATE_IN_PROGRESS",
                     ClientRequestToken=self.cfn.create_stack.call_args.kwargs["ClientRequestToken"])
        self.cfn.get_paginator.return_value.paginate.return_value = [{"StackEvents": [event]}]
        self.permit("delete", CLEANUP)
        grant = json.loads((self.root / "permit.json").read_bytes())
        def replace(StackName):
            if StackName == ID:
                self.install(dict(grant, **REQUESTER._asdict()))
            return {"Stacks": [self.live]}
        self.cfn.describe_stacks.side_effect = replace
        with self.assertRaisesRegex(stack.Refused, "wrong operator"):
            self.call()
        self.assertEqual(self.journal(), ([(None,)], 1))
        self.cfn.delete_stack.assert_not_called()
        self.cfn.describe_stacks.side_effect = None
        self.permit("delete", CLEANUP)
        self.fake_sts()
        with patch.object(alm, "clients", return_value=(self.runner, self.iam, self.cfn, self.open_s3)), \
                patch.object(alm.subprocess, "Popen", partial(pipe_transport, CLEANUP)), redirect_stdout(io.StringIO()):
            alm.request("delete", self.sha)
        self.assertEqual(self.journal(), ([(ID,)], 2))
        self.assertEqual(self.cfn.delete_stack.call_args.kwargs["StackName"], ID)
        self.cfn.create_stack.assert_called_once()
        self.open_s3.assert_not_called()

    def test_spent_permits_stop_before_challenge_or_live_reads(self):
        self.create()
        for operation in ("create", "status", "delete"):
            if operation != "create":
                self.permit(operation)
                self.call()
            before = self.journal()
            self.cfn.reset_mock()
            self.iam.reset_mock()
            for status in ("DELETE_IN_PROGRESS", "DELETE_FAILED", "DELETE_COMPLETE"):
                self.live.update(StackStatus=status)
                with self.subTest(operation=operation, status=status):
                    with self.assertRaisesRegex(stack.Refused, "permit consumed"):
                        self.call()
                    self.assertEqual((self.iam.mock_calls, self.cfn.mock_calls), ([], []))
                    source = io.StringIO(self.message() + "[]\n")
                    sink = io.StringIO()
                    with patch.object(alm, "verify") as sts, patch.object(alm, "clients") as clients:
                        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
                            alm.serve(source, sink, self.operator)
                        sts.assert_not_called()
                        clients.assert_not_called()
                    self.assertEqual(sink.getvalue(), "")
                    self.assertEqual(self.journal(), before)
            self.live.update(StackStatus="CREATE_COMPLETE")

    def test_recovery_expires_before_saving_or_deleting(self):
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        event = dict(PhysicalResourceId=ID, StackId=ID, LogicalResourceId=NAME,
                     ResourceType="AWS::CloudFormation::Stack", ResourceStatus="CREATE_IN_PROGRESS",
                     ClientRequestToken=self.cfn.create_stack.call_args.kwargs["ClientRequestToken"])
        self.cfn.describe_stacks.side_effect = None
        self.cfn.get_paginator.return_value.paginate.return_value = [{"StackEvents": [event]}]
        for operation in ("status", "delete"):
            self.permit(operation)
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(stack.Refused, "authorization changed"):
                    self.call(lambda: not self.cfn.get_paginator.called)
                self.cfn.get_paginator.assert_called_once()
                self.assertEqual(self.journal(), ([(None,)], 1))
                self.cfn.delete_stack.assert_not_called()
                self.cfn.reset_mock()
        self.permit("status")
        # Inject an interrupted durable write. The nonce must roll back with the stack ID.
        with closing(sqlite3.connect(self.root / "runs.db")) as db:
            db.execute("CREATE TRIGGER fail BEFORE UPDATE ON runs BEGIN SELECT RAISE(ABORT, 'cut'); END")
            with self.assertRaisesRegex(sqlite3.IntegrityError, "cut"):
                self.call()
            self.assertEqual(self.journal(), ([(None,)], 1))
            db.execute("DROP TRIGGER fail")
        self.assertEqual(self.call(), "CREATE_COMPLETE")
        self.assertEqual(self.journal(), ([(ID,)], 2))

    def test_permit_replacement_during_challenge(self):
        source = io.StringIO(self.message() + '["auth","date","proof"]\n')
        def replace(*args):
            self.permit("create")
        with patch.object(alm, "verify") as sts, patch.object(alm, "clients") as clients, \
                patch.object(alm, "send", side_effect=replace):
            with self.assertRaisesRegex(stack.Refused, "expired challenge"):
                alm.serve(source, io.StringIO(), self.operator)
            sts.assert_not_called()
            clients.assert_not_called()
        self.create()

    def test_delete_loses_approval_during_live_read(self):
        self.create()
        self.permit("delete")
        def replace(**kwargs):
            self.permit("status")
            return {"Stacks": [self.live]}
        self.cfn.describe_stacks.side_effect = replace
        with self.assertRaisesRegex(stack.Refused, "wrong permit"):
            self.call()
        self.cfn.delete_stack.assert_not_called()
        self.assertEqual(self.journal(), ([(ID,)], 1))

    def test_spent_nonce_cannot_adopt_an_unconfirmed_stack(self):
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        self.cfn.describe_stacks.side_effect = None
        self.permit("status", nonce=f"{self.counter:032x}")
        self.cfn.reset_mock()
        self.iam.reset_mock()
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()
        self.assertEqual(self.journal(), ([(None,)], 1))
        self.assertEqual((self.iam.mock_calls, self.cfn.mock_calls), ([], []))

    def test_locked_or_missing_journal_never_creates(self):
        with (self.root / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.call()
        (self.root / "runs.db").rename(self.root / "saved.db")
        with self.assertRaises(sqlite3.OperationalError):
            self.call()
        self.assertFalse((self.root / "runs.db").exists())
        self.assertEqual((self.iam.mock_calls, self.cfn.mock_calls), ([], []))
        (self.root / "saved.db").rename(self.root / "runs.db")
        self.create()

    def test_malformed_protocol_never_calls_sts(self):
        valid = self.message()
        with patch.object(alm.http.client, "HTTPSConnection") as sts, patch.object(alm, "clients") as clients:
            for data in ("x" * 16384 + "\n", valid.rstrip(), "{\n", "[]\n", '[1,2]\n',
                         json.dumps({self.op: 1, self.sha: 2}) + "\n[]\n",
                         valid + "{}\n", valid + "[1,2,3]\n", valid + "[]\n", valid + "x" * 16384 + "\n"):
                with self.subTest(length=len(data)), self.assertRaises(stack.Refused):
                    alm.serve(io.StringIO(data), io.StringIO(), self.operator)
            sts.assert_not_called()
            clients.assert_not_called()

    def test_unexpected_errors_are_redacted(self):
        err = io.StringIO()
        with patch.object(sys, "argv", ["apm", "serve", *self.operator]), patch.object(alm.signal, "alarm"), \
                patch.object(alm, "serve", side_effect=RuntimeError("private detail")), redirect_stderr(err):
            self.assertEqual(alm.main(), 1)
        self.assertEqual(err.getvalue(), "APM operation unconfirmed. Check status with a fresh permit.\n")

    def test_interrupted_request_after_proof(self):
        for operation in ("create", "delete", "status"):
            self.permit(operation)
            challenge = self.prefix() + "a" * 64
            for response, exit_code in (("", 1), ('"partial"', 0), ("bad\n", 0), ('"bad status"\n', 0),
                                        ('"CREATE_COMPLETE"\n', 1), ("[]\n", 0)):
                with self.subTest(operation=operation, response=response, exit_code=exit_code):
                    out, err = io.StringIO(), io.StringIO()
                    proof = ["test", "date", "proof"]
                    with patch.object(sys, "argv", ["alm", "request", operation, self.sha]), \
                            patch.object(alm.subprocess, "Popen") as spawn, \
                            patch.object(alm, "sign", return_value=proof) as signed, \
                            redirect_stdout(out), redirect_stderr(err):
                        proc = spawn.return_value.__enter__.return_value
                        proc.stdin = io.StringIO()
                        proc.stdout = io.StringIO(json.dumps(challenge) + "\n" + response)
                        proc.wait.return_value = exit_code
                        self.assertEqual(alm.main(), 1)
                    signed.assert_called_once_with(challenge)
                    self.assertEqual(list(map(json.loads, proc.stdin.getvalue().splitlines())),
                                     [[operation, self.sha, self.pin], proof])
                    self.assertEqual(out.getvalue(), "")
                    self.assertEqual(err.getvalue(), "APM operation unconfirmed. Check status with a fresh permit.\n")

    def test_rejected_challenge_never_sends_proof(self):
        challenge = self.prefix() + "a" * 64
        for bad in (None, challenge.replace("create", "delete"), challenge.replace(self.sha, "0" * 64),
                    challenge.replace("v2:", "v1:"), challenge[:-1], challenge[:-1] + "g",
                    challenge.replace("requester", "cleanup"), challenge.replace(REQUESTER.caller_id, "d" * 64),
                    challenge.replace(self.pin, "e" * 64), f"apm-alm-v9-v1:create:{self.sha}:" + "a" * 64):
            with self.subTest(challenge=bad):
                err = io.StringIO()
                with patch.object(sys, "argv", ["alm", "request", "create", self.sha]), \
                        patch.object(alm.subprocess, "Popen") as spawn, patch.object(alm, "sign") as signed, \
                        redirect_stderr(err):
                    signed.return_value = ["test", "date", "proof"]
                    proc = spawn.return_value.__enter__.return_value
                    proc.stdin = io.StringIO()
                    proc.stdout = io.StringIO("" if bad is None else json.dumps(bad) + "\n")
                    self.assertEqual(alm.main(), 1)
                signed.assert_not_called()
                self.assertEqual(json.loads(proc.stdin.getvalue()), ["create", self.sha, self.pin])
                reason = "incomplete message" if bad is None else "invalid approval"
                self.assertEqual(err.getvalue(), f"APM refused: {reason}\n")

    def unconfirmed_operation(self):
        source = io.StringIO(self.message() + '["auth","date","proof"]\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["apm", "serve", *self.operator]), patch.object(alm.signal, "alarm"), \
                patch.object(sys, "stdin", source), patch.object(alm, "verify", return_value=self.caller), \
                patch.object(alm, "clients", return_value=(self.runner, self.iam, self.cfn, self.open_s3)), \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(alm.main(), 1)
        self.assertEqual(len(out.getvalue().splitlines()), 1)  # challenge only
        self.assertEqual(err.getvalue(), "APM operation unconfirmed. Check status with a fresh permit.\n")

    def unconfirmed_submission(self):
        self.unconfirmed_operation()
        getattr(self.cfn, self.op + "_stack").assert_called_once()

    def test_delete_rechecks_exact_permit_and_challenge_after_commit(self):
        self.create()
        permit = self.root / "permit.json"
        def replace():
            permit.write_bytes(permit.read_bytes() + b"\n")  # Same fields and nonce, different pin.
        def withdraw():
            permit.rename(self.root / "withdrawn")
        def expire_permit():
            self.clock += timedelta(seconds=30)
        def expire_challenge():
            self.clock += timedelta(seconds=60)
        for count, action in enumerate((replace, withdraw, expire_permit, expire_challenge), 2):
            lifetime = 30 if action == expire_permit else 300
            self.permit("delete", until=(self.clock + timedelta(seconds=lifetime)).isoformat())
            self.cfn.delete_stack.reset_mock()
            with self.subTest(action=action.__name__), self.after_commit(action), \
                    patch.object(alm, "time", monotonic=lambda: self.clock.timestamp()):
                self.unconfirmed_operation()
                self.cfn.delete_stack.assert_not_called()
                self.assertEqual(self.journal(), ([(ID,)], count))

    def test_recovered_delete_burns_permit_at_deadline_and_needs_fresh_authority(self):
        self.lost_reply_after_expiry()
        self.permit("delete", CLEANUP, until=(self.clock + timedelta(seconds=30)).isoformat())
        spent = json.loads((self.root / "permit.json").read_bytes())["nonce"]
        def advance_30_seconds():
            self.clock += timedelta(seconds=30)
        with self.after_commit(advance_30_seconds), self.assertRaisesRegex(RuntimeError, "unconfirmed"):
            self.call()
        self.cfn.delete_stack.assert_not_called()
        self.assertEqual(self.journal(), ([(ID,)], 2))
        self.cfn.get_paginator.assert_called_once_with("describe_stack_events")
        self.cfn.reset_mock()
        self.permit("delete", CLEANUP, nonce=spent)
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()
        self.assertEqual(self.cfn.mock_calls, [])
        self.permit("status", CLEANUP)
        self.assertEqual(self.call(), "CREATE_COMPLETE")
        self.permit("delete", CLEANUP, until=(self.clock + timedelta(seconds=31)).isoformat())
        fresh = json.loads((self.root / "permit.json").read_bytes())["nonce"]
        self.cfn.delete_stack.side_effect = lambda **kw: self.live.update(StackStatus="DELETE_IN_PROGRESS")
        with self.after_commit(advance_30_seconds):  # One second left.
            self.assertEqual(self.call(), "DELETE_IN_PROGRESS")
        self.cfn.delete_stack.assert_called_once_with(StackName=ID, RoleARN=ROLE, ClientRequestToken="apm-" + fresh)
        self.cfn.get_paginator.assert_not_called()
        self.assertEqual(self.journal(), ([(ID,)], 4))

    def test_unconfirmed_create_readback(self):
        self.cfn.describe_stacks.side_effect = [missing(), missing(ID)]
        self.unconfirmed_submission()
        self.assertEqual(self.journal(), ([(ID,)], 1))

    def test_unconfirmed_create_identity(self):
        self.cfn.describe_stacks.side_effect = [missing()]
        self.cfn.create_stack.return_value = {"StackId": "invalid"}
        self.unconfirmed_submission()
        self.assertEqual(self.journal(), ([(None,)], 1))

    def test_unconfirmed_delete_readback(self):
        self.create()
        self.permit("delete")
        self.cfn.describe_stacks.side_effect = [{"Stacks": [self.live]}, missing(ID)]
        self.unconfirmed_submission()
        self.assertEqual(self.journal(), ([(ID,)], 2))

    def test_unconfirmed_invalid_status(self):
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [dict(self.live, StackStatus="invalid")]}]
        self.unconfirmed_submission()
        self.assertEqual(self.journal(), ([(ID,)], 1))

    def test_request_serve_create_renew_delete_readback(self):
        self.round_trip(REQUESTER)

    def test_request_serve_independent_cleanup_after_expiry(self):
        self.round_trip(CLEANUP)

    def round_trip(self, teardown):
        # Real SDK request shape validation. No sockets, profile reads or Amazon endpoints.
        session = boto3.Session(aws_access_key_id="fake", aws_secret_access_key="fake", region_name=stack.REGION)
        cfn = session.client("cloudformation")
        stub = self.enterContext(Stubber(cfn))
        stub.add_client_error("describe_stacks", "ValidationError", f"Stack with id {NAME} does not exist",
                              expected_params={"StackName": NAME})
        stub.add_response("create_stack", {"StackId": ID}, dict(StackName=NAME, RoleARN=ROLE, ClientRequestToken=TOKEN,
                          TemplateBody=TEMPLATE.decode(), Capabilities=["CAPABILITY_NAMED_IAM"],
                          Parameters=[dict(ParameterKey="Kind", ParameterValue="ci")], Tags=self.tags))
        for status in ("CREATE_COMPLETE", "CREATE_COMPLETE", "DELETE_IN_PROGRESS", "DELETE_COMPLETE"):
            if status == "DELETE_IN_PROGRESS":
                stub.add_response("delete_stack", {}, dict(StackName=ID, RoleARN=ROLE, ClientRequestToken=ANY))
            stub.add_response("describe_stacks", {"Stacks": [dict(self.live, StackStatus=status)]}, {"StackName": ID})
        self.enterContext(patch.object(alm, "clients", return_value=(self.runner, self.iam, cfn, self.open_s3)))
        self.fake_sts()
        for op, expected in [("create", "CREATE_COMPLETE"), ("delete", "DELETE_IN_PROGRESS"),
                             ("status", "DELETE_COMPLETE")]:
            forced = REQUESTER if op == "create" else teardown
            self.permit(op, forced)
            out = io.StringIO()
            with redirect_stdout(out), patch.object(alm.subprocess, "Popen", partial(pipe_transport, forced)):
                alm.request(op, self.sha)
            self.assertEqual(out.getvalue(), expected + "\n")
            self.clock += timedelta(hours=4)
        stub.assert_no_pending_responses()
        self.open_s3.assert_not_called()

    def stage(self, data=LARGE):
        self.template.write_bytes(data)
        self.manifest.update(template_sha256=stack.digest(data), template_s3=dict(bucket=BUCKET, version_id=VERSION))
        self.permit("create")
        self.cfn.describe_stacks.side_effect = missing()
        self.s3.get_object.return_value = dict(Body=io.BytesIO(data), ContentLength=len(data), VersionId=VERSION)

    def test_versioned_create_sdk(self):
        self.stage()
        session = boto3.Session(aws_access_key_id="fake", aws_secret_access_key="fake", region_name=stack.REGION)
        s3, cfn = session.client("s3"), session.client("cloudformation")
        objects = self.enterContext(Stubber(s3))
        stacks = self.enterContext(Stubber(cfn))
        raw = io.BytesIO(LARGE)
        objects.add_response("get_object", dict(Body=StreamingBody(raw, len(LARGE)), ContentLength=len(LARGE),
                             VersionId=VERSION), dict(Bucket=BUCKET, Key=KEY, ExpectedBucketOwner=ACCOUNT,
                                                     VersionId=VERSION))
        stacks.add_client_error("describe_stacks", "ValidationError", f"Stack with id {NAME} does not exist",
                                expected_params={"StackName": NAME})
        stacks.add_response("create_stack", {"StackId": ID}, dict(StackName=NAME, RoleARN=ROLE, ClientRequestToken=TOKEN,
                            TemplateURL=URL, Capabilities=["CAPABILITY_NAMED_IAM"],
                            Parameters=[dict(ParameterKey="Kind", ParameterValue="ci")], Tags=self.tags))
        stacks.add_response("describe_stacks", {"Stacks": [self.live]}, {"StackName": ID})
        host, frozen, sts = Mock(), Mock(), Mock()
        host.get_credentials.return_value = Credentials("fake", "fake", "temporary")
        sts.get_caller_identity.return_value = self.runner
        services = dict(sts=sts, iam=self.iam, cloudformation=cfn, s3=s3)
        frozen.client.side_effect = lambda name, **kw: services[name]
        source = io.StringIO(self.message() + '["auth","date","proof"]\n')
        sink = io.StringIO()
        with patch.object(alm, "verify", return_value=self.caller), \
                patch.object(alm.boto3, "Session", side_effect=[host, frozen]) as sessions:
            try:
                alm.serve(source, sink, self.operator)
            except stack.Refused as exc:
                self.fail(f"approved large create refused: {exc}")
        self.assertEqual(sink.getvalue().splitlines()[1:], ['"CREATE_COMPLETE"'])
        self.assertTrue(raw.closed)
        self.assertEqual(self.journal(), ([(ID,)], 1))
        objects.assert_no_pending_responses()
        stacks.assert_no_pending_responses()
        self.assertEqual(sessions.call_count, 2)
        self.assertEqual([c.args[0] for c in frozen.client.call_args_list], list(services))
        call = frozen.client.call_args_list[-1]
        self.assertEqual(call.kwargs["endpoint_url"], "https://s3.us-east-1.amazonaws.com")
        self.assertEqual(call.kwargs["config"].retries["total_max_attempts"], 1)

    def sdk_s3(self):
        session = boto3.Session(aws_access_key_id="fake", aws_secret_access_key="fake",
                                aws_session_token="temporary", region_name=stack.REGION)
        with patch.object(alm.boto3, "Session", return_value=session), \
                patch("botocore.client.BaseClient._make_api_call", return_value=self.runner):
            _, _, _, open_s3 = alm.clients()
        s3 = open_s3()
        self.open_s3.return_value = s3
        return s3

    def test_sdk_reads_exact_regional_version(self):
        self.stage()
        s3 = self.sdk_s3()
        raw = io.BytesIO(LARGE)
        response = AWSResponse(URL, 200, {"x-amz-version-id": VERSION, "content-length": str(len(LARGE))}, raw)
        with patch.object(s3._endpoint.http_session, "send", return_value=response) as send:
            self.create()
            send.assert_called_once()
            request, = send.call_args.args
            self.assertEqual((request.method, request.url), ("GET", URL))
            self.assertEqual(request.headers["x-amz-expected-bucket-owner"], ACCOUNT.encode())
        self.assertTrue(raw.closed)
        self.assertEqual(self.cfn.create_stack.call_args.kwargs["TemplateURL"], URL)

    def test_region_redirect_never_retries_or_probes(self):
        self.stage()
        s3 = self.sdk_s3()
        raw = Mock()
        raw.stream.return_value = [b"<Error><Code>PermanentRedirect</Code></Error>"]
        response = AWSResponse(URL, 301, {"x-amz-bucket-region": "us-west-2"}, raw)
        with patch.object(s3._endpoint.http_session, "send", return_value=response) as send:
            with self.assertRaisesRegex(stack.Refused, "template read failed"):
                self.call()
            send.assert_called_once()
        self.cfn.create_stack.assert_not_called()
        self.assertEqual(self.journal(), ([], 0))

    def test_template_limits_and_local_digest(self):
        for data, staged in [(b"", False), (TEMPLATE.ljust(51200), True), (TEMPLATE.ljust(51201), False),
                             (LARGE, False), (TEMPLATE.ljust(1048577), True)]:
            self.stage(data)
            if not staged:
                self.manifest.pop("template_s3")
                self.permit("create")
            with self.subTest(size=len(data)), self.assertRaises(stack.Refused):
                self.call()
        self.stage()
        self.template.write_bytes(LARGE[:-1] + b"x")
        with self.assertRaisesRegex(stack.Refused, "wrong template"):
            self.call()
        self.stage(LARGE[:-1] + b"\xff")
        with self.assertRaises(UnicodeDecodeError):
            self.call()
        self.open_s3.assert_not_called()
        self.cfn.create_stack.assert_not_called()
        self.assertEqual(self.journal(), ([], 0))
        self.template.write_bytes(TEMPLATE.ljust(51200))
        self.manifest.pop("template_s3")
        self.manifest["template_sha256"] = stack.digest(self.template.read_bytes())
        self.permit("create")
        self.create()
        self.assertEqual(self.cfn.create_stack.call_args.kwargs["TemplateBody"], TEMPLATE.ljust(51200).decode())
        self.open_s3.assert_not_called()

    def test_template_maximum_bounded_read(self):
        data = TEMPLATE.ljust(1048576)
        self.stage(data)
        body = Mock(wraps=io.BytesIO(data))
        self.s3.get_object.return_value["Body"] = body
        self.create()
        self.assertEqual([c.args for c in body.read.call_args_list], [(len(data) + 1,), (1,)])
        body.close.assert_called_once()
        self.assertIn(stack.digest(data), self.cfn.create_stack.call_args.kwargs["TemplateURL"])

    def test_version_and_bucket_are_only_owner_fields(self):
        self.stage()
        ref = self.manifest["template_s3"]
        invalid = [None, URL, {}, {"bucket": BUCKET}, {"version_id": VERSION},
                   dict(ref, key=KEY), dict(ref, url=URL), dict(ref, region=stack.REGION), dict(ref, owner=ACCOUNT)]
        invalid.extend(dict(ref, bucket=b) for b in (
            None, 1, "", "aa", "b"*64, "-abc", "abc-", "a.b", "127.0.0.1", "https://bucket", "ABC",
            "abc@aws", "abc\n", "arn:aws:s3:accesspoint", "foo-" + ACCOUNT, "xn--abc", "sthree-test", "amzn-s3-demo-bucket",
            "foo-s3alias", "foo--ol-s3", "foo.mrap", "foo--x-s3", "foo--table-s3", "foo-op-s3", "foo-an"))
        invalid.extend(dict(ref, version_id=v) for v in (
            None, True, "", "null", "NULL", " ", " v", "v\n", "\x00", "é", "v&other", "v?key", "v#fragment",
            "a%2Fb", URL, "//other", "/key", "../key", "v"*1025, "+"*340))
        for i, spec in enumerate(invalid):
            with self.subTest(case=i), patch.dict(self.manifest, template_s3=spec):
                self.permit("create")
                with self.assertRaises(stack.Refused):
                    self.call()
        with patch.dict(self.manifest, TemplateURL=URL), self.assertRaises(stack.Refused):
            self.permit("create")
            self.call()
        self.permit("create")
        for fields in (["create", self.sha, URL], ["create", URL], ["update", self.sha]):
            with self.assertRaises(stack.Refused):
                alm.serve(io.StringIO(json.dumps(fields) + "\n"), io.StringIO(), self.operator)
        self.assertEqual((self.open_s3.mock_calls, self.iam.mock_calls, self.cfn.mock_calls), ([], [], []))

    def test_mismatched_staged_bytes_never_create(self):
        for data in (LARGE[:-1], LARGE + b" ", LARGE[:-1] + b"x"):
            self.stage()
            body = io.BytesIO(data)
            self.s3.get_object.return_value["Body"] = body
            self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
            with self.assertRaisesRegex(stack.Refused, "wrong staged template", msg=f"size={len(data)}"):
                self.call()
            self.assertTrue(body.closed)
            self.cfn.create_stack.assert_not_called()
            self.assertEqual(self.journal(), ([], 0))

    def test_staged_metadata_bound_to_approval(self):
        for change in [dict(VersionId=v) for v in (None, "null", VERSION + "x")] + [
                dict(ContentLength=n) for n in (None, len(LARGE) - 1, len(LARGE) + 1)] + [
                dict(ContentEncoding="gzip"), dict(ResponseMetadata={"HTTPHeaders": {"x-amz-bucket-region": "west"}})]:
            self.stage()
            response = self.s3.get_object.return_value
            response.update(change)
            self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
            with self.assertRaisesRegex(stack.Refused, "wrong staged template", msg=str(change)):
                self.call()
            self.assertTrue(response["Body"].closed)
            self.cfn.create_stack.assert_not_called()
            self.assertEqual(self.journal(), ([], 0))

    def test_only_authorized_fresh_create_reads_s3(self):
        self.stage(TEMPLATE.ljust(51201))
        with patch.object(stack, "ROOT", self.root / "disabled"), self.assertRaises(FileNotFoundError):
            self.call()
        self.permit("delete")
        self.op = "create"
        with self.assertRaisesRegex(stack.Refused, "wrong permit"):
            self.call()
        self.permit("create")
        for subject, changes in [(self.caller, dict(Account="other")), (self.runner, dict(UserId="wrong")),
                                 (self.execution, dict(Arn=ROLE + "x")), (self.agent, dict(RoleId="wrong"))]:
            with patch.dict(subject, changes), self.assertRaises(stack.Refused):
                self.call()
        self.cfn.describe_stacks.side_effect = None
        with self.assertRaisesRegex(stack.Refused, "name already used"):
            self.call()
        self.cfn.describe_stacks.side_effect = missing()
        self.open_s3.assert_not_called()
        with self.assertRaisesRegex(stack.Refused, "authorization changed"):
            self.call(lambda: not self.open_s3.called)
        self.s3.get_object.assert_not_called()
        self.open_s3.reset_mock()
        self.create()
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()
        self.permit("create")
        with self.assertRaisesRegex(stack.Refused, "name already used"):
            self.call()
        self.template.rename(self.root / "unavailable")
        for op in ("status", "delete"):
            self.permit(op)
            self.call()
        self.open_s3.assert_called_once()
        self.s3.get_object.assert_called_once()
        self.cfn.create_stack.assert_called_once()
        self.cfn.delete_stack.assert_called_once()

    def test_permit_replaced_during_get(self):
        self.stage()
        def replace(**kwargs):
            self.permit("create")
            return self.s3.get_object.return_value
        self.s3.get_object.side_effect = replace
        with self.assertRaisesRegex(stack.Refused, "authorization changed"):
            self.call()
        self.s3.get_object.assert_called_once()
        self.cfn.create_stack.assert_not_called()
        self.assertEqual(self.journal(), ([], 0))

    def test_s3_failure_redacts_inputs(self):
        self.stage()
        self.s3.get_object.side_effect = RuntimeError(URL + VERSION + ACCOUNT + TEMPLATE.decode())
        source = io.StringIO(self.message() + '["auth","date","proof"]\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["apm", "serve", *self.operator]), patch.object(alm.signal, "alarm"), \
                patch.object(sys, "stdin", source), patch.object(alm, "verify", return_value=self.caller), \
                patch.object(alm, "clients", return_value=(self.runner, self.iam, self.cfn, self.open_s3)), \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(alm.main(), 1)
        self.assertRegex(out.getvalue(), f'^"{self.prefix()}[0-9a-f]{{64}}"\\n\\Z')
        self.assertEqual(err.getvalue(), "APM operation unconfirmed. Check status with a fresh permit.\n")
        self.s3.get_object.assert_called_once()
        self.cfn.create_stack.assert_not_called()
        self.assertEqual(self.journal(), ([], 0))

    def fake_sts(self):
        session = self.enterContext(patch.object(alm.boto3, "Session"))
        session.return_value.get_credentials.return_value = Credentials("ASIA" + "A" * 16, "fake", "temporary")
        self.enterContext(patch("botocore.auth.get_current_datetime", return_value=START))
        conn = self.enterContext(patch.object(alm.http.client, "HTTPSConnection")).return_value

        def respond():
            method, path, body, headers = conn.request.call_args.args
            self.assertEqual((method, path, body), ("POST", "/", alm.BODY))
            expected = alm.sign(headers["X-Apm-Challenge"])
            actual = [headers[k] for k in ("Authorization", "X-Amz-Date", "X-Amz-Security-Token")]
            result = Mock(status=200 if actual == expected else 403)
            fields = "".join(f"<{k}>{v}</{k}>" for k, v in self.caller.items())
            result.read.return_value = f"<Response><GetCallerIdentityResult>{fields}</GetCallerIdentityResult></Response>"
            return result

        conn.getresponse.side_effect = respond
        return conn

    def test_same_second_replay_and_wrong_audience(self):
        conn = self.fake_sts()
        proof = alm.sign("one")
        self.assertEqual(alm.verify("one", proof), self.caller)
        with self.assertRaisesRegex(stack.Refused, "STS refused"):
            alm.verify("two", proof)
        proof[0] = proof[0].replace(";x-apm-challenge", "")
        with self.assertRaisesRegex(stack.Refused, "invalid proof"):
            alm.verify("two", proof)
        self.assertEqual(conn.request.call_count, 2)

    def test_runner_session_frozen_once_and_fixed_endpoints(self):
        host, frozen = Mock(), Mock()
        host.get_credentials.return_value = Credentials("fake", "fake", "temporary")
        with patch.object(alm.boto3, "Session", side_effect=[host, frozen]) as sessions:
            alm.clients()
        self.assertEqual(sessions.call_args.kwargs["aws_session_token"], "temporary")
        self.assertEqual([c.kwargs["endpoint_url"] for c in frozen.client.call_args_list],
                         ["https://sts.us-east-1.amazonaws.com", "https://iam.amazonaws.com",
                          "https://cloudformation.us-east-1.amazonaws.com"])
        for call in frozen.client.call_args_list:
            self.assertEqual(call.kwargs["config"].retries["total_max_attempts"], 1)
        host.get_credentials.return_value = Credentials("fake", "fake")
        with patch.object(alm.boto3, "Session", return_value=host), self.assertRaises(stack.Refused):
            alm.clients()

    def test_no_approval_or_wrong_material(self):
        with patch.object(stack, "ROOT", self.root / "disabled"), self.assertRaises(FileNotFoundError):
            self.call()
        for key, value in dict(account="other", project="alm", kind="prod", run_id="run/1", region="us-west-2",
                               execution_arn=ROLE + "-other", approved_at=(START + timedelta(minutes=1)).isoformat(),
                               expires_at="2026-12-01T14:00:00", minutes=180, extra="flag").items():
            with self.subTest(key=key), patch.dict(self.manifest, {key: value}), self.assertRaises(stack.Refused):
                self.permit("create")
                self.call()
        self.permit("create")
        self.template.write_bytes(TEMPLATE + b" ")
        self.cfn.describe_stacks.side_effect = [missing(), {"Stacks": [self.live]}]
        with self.assertRaisesRegex(stack.Refused, "wrong template"):
            self.call()
        self.manifest["parameters"]["Kind"] = "other"
        (self.root / "manifest.json").write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(stack.Refused, "manifest mismatch"):
            self.call()
        self.cfn.create_stack.assert_not_called()

    def test_ci_is_two_hours_and_proof_has_its_own_duration(self):
        self.manifest.pop("minutes")
        self.permit("create")
        self.assertEqual(stack.approval(self.op, self.sha, self.operator)[0]["minutes"], 120)
        with patch.dict(self.manifest, kind="pb"), self.assertRaises(stack.Refused):
            self.permit("create")
            stack.approval(self.op, self.sha, self.operator)
        self.manifest.update(minutes=120)
        self.permit("create")
        self.assertEqual(stack.approval(self.op, self.sha, self.operator)[0]["minutes"], 120)
        for minutes in (119, 121, 180, 181):
            with self.subTest(minutes=minutes):
                self.manifest.update(minutes=minutes, expires_at=(START + timedelta(minutes=minutes)).isoformat())
                self.permit("create")
                with self.assertRaises(stack.Refused):
                    stack.approval(self.op, self.sha, self.operator)
        self.manifest.update(kind="pb", minutes=181, expires_at=(START + timedelta(minutes=181)).isoformat())
        self.permit("create")
        self.assertEqual(stack.approval(self.op, self.sha, self.operator)[0]["name"], "alm-v9-pb-test-1")

    def test_recorded_longer_ci_still_allows_status_and_cleanup_after_expiry(self):
        self.manifest.update(minutes=180, expires_at=(START + timedelta(hours=3)).isoformat())
        self.tags[-1]["Value"] = self.manifest["expires_at"]
        self.clock += timedelta(hours=4)
        self.permit("status", CLEANUP)
        with self.assertRaisesRegex(stack.Refused, "no matching create intent"):
            self.call()
        self.cfn.describe_stacks.assert_not_called()
        # Simulate the exact locked intent and saved ID from a previous launch.
        with closing(sqlite3.connect(self.root / "runs.db")) as db:
            db.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", (NAME, self.sha, TOKEN, ID))
            db.commit()
        self.permit("status", CLEANUP)
        self.assertEqual(self.call(), "CREATE_COMPLETE")
        self.permit("delete", CLEANUP)
        self.cfn.delete_stack.side_effect = lambda **kw: self.live.update(StackStatus="DELETE_IN_PROGRESS")
        self.assertEqual(self.call(), "DELETE_IN_PROGRESS")
        self.cfn.delete_stack.assert_called_once_with(StackName=ID, RoleARN=ROLE, ClientRequestToken=ANY)
        self.cfn.create_stack.assert_not_called()

    def test_wrong_principal_trust_boundary_or_region(self):
        with patch.dict(self.caller, UserId="other:apm-test"), self.assertRaisesRegex(stack.Refused, "wrong principal"):
            self.call()
        for subject, change in [(self.runner, self.caller),
                                (self.caller, {"Account": "other"}), (self.agent, {"RoleId": "new"}),
                                (self.agent, {"Arn": policy.role_arn(ACCOUNT, "other")}),
                                (self.agent, {"AssumeRolePolicyDocument": {"Statement": []}}),
                                (self.execution, {"RoleId": "new"}), (self.execution, {"Arn": ROLE + "x"}),
                                (self.execution, {"PermissionsBoundary": {"PermissionsBoundaryArn": "other"}}),
                                (self.execution["AssumeRolePolicyDocument"]["Statement"][0], {"Principal": "*"}),
                                (self.boundary, {"DefaultVersionId": "v2"}), (self.boundary, {"PolicyId": "new"})]:
            with patch.dict(subject, change), self.assertRaises(stack.Refused):
                self.call()
        self.cfn.describe_stacks.assert_not_called()

    def test_preexisting_and_unknown_lookup(self):
        with self.assertRaisesRegex(stack.Refused, "name already used"):
            self.call()
        self.cfn.describe_stacks.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        self.cfn.create_stack.assert_not_called()

    def test_expiry_at_dispatch_and_cleanup_only(self):
        self.cfn.describe_stacks.side_effect = missing()
        with self.assertRaisesRegex(stack.Refused, "authorization changed"):
            self.call(lambda: False)
        self.clock += timedelta(minutes=5)
        with self.assertRaisesRegex(stack.Refused, "expired"):
            self.call()
        self.permit("delete")
        self.op = "create"
        with self.assertRaisesRegex(stack.Refused, "wrong permit"):
            self.call()
        self.clock += timedelta(minutes=20)
        self.permit("create")
        with self.assertRaisesRegex(stack.Refused, "launch expired"):
            self.call()
        self.cfn.create_stack.assert_not_called()

    def test_lost_create_requires_original_event_and_recovers_rollback(self):
        self.cfn.describe_stacks.side_effect = missing()
        self.cfn.create_stack.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.call()
        self.cfn.describe_stacks.side_effect = None
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()
        self.permit("create")
        with self.assertRaisesRegex(stack.Refused, "name already used"):
            self.call()
        self.clock += timedelta(days=1)
        self.permit("delete")
        self.live.update(StackStatus="ROLLBACK_COMPLETE")
        event = dict(PhysicalResourceId=ID, StackId=ID, LogicalResourceId=NAME,
                     ResourceType="AWS::CloudFormation::Stack", ResourceStatus="CREATE_IN_PROGRESS")
        self.cfn.get_paginator.return_value.paginate.return_value = [{"StackEvents": []}, {"StackEvents": [event]}]
        with self.assertRaisesRegex(stack.Refused, "unconfirmed create"):
            self.call()
        self.cfn.delete_stack.assert_not_called()
        event["ClientRequestToken"] = self.cfn.create_stack.call_args.kwargs["ClientRequestToken"]
        self.call()
        self.assertEqual(self.cfn.delete_stack.call_args.kwargs["StackName"], ID)
        self.cfn.create_stack.assert_called_once()

    def test_drift_never_deletes_or_adopts_another_id(self):
        self.create()
        self.permit("delete")
        for change in [dict(StackId=ID[:-1] + "b"), dict(StackName=NAME + "-other"), dict(RoleARN="other"),
                       dict(ParentId=ID), dict(RootId=ID),
                       dict(Tags=self.tags[:-1]), dict(Tags=self.tags + self.tags), dict(StackStatus="CREATE_IN_PROGRESS"),
                       *[dict(Tags=[dict(t, Value="wrong") if n == i else t for n, t in enumerate(self.tags)])
                         for i in range(3)]]:
            with patch.dict(self.live, change), self.assertRaises(stack.Refused):
                self.call()
        self.cfn.delete_stack.assert_not_called()

    def test_delete_failed_after_detach_requires_fresh_permit(self):
        self.create()
        self.permit("delete")
        self.live.update(StackStatus="DELETE_FAILED")
        self.assertEqual(self.call(), "DELETE_FAILED")
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()
        self.permit("delete")
        self.cfn.delete_stack.side_effect = lambda **kw: self.live.update(StackStatus="DELETE_IN_PROGRESS")
        self.assertEqual(self.call(), "DELETE_IN_PROGRESS")
        self.assertEqual(self.cfn.delete_stack.call_count, 2)
        self.live.update(StackStatus="DELETE_COMPLETE")
        self.permit("status")
        self.assertEqual(self.call(), "DELETE_COMPLETE")
        with self.assertRaisesRegex(stack.Refused, "permit consumed"):
            self.call()


def missing(name=NAME):
    return stack.ClientError({"Error": {"Code": "ValidationError", "Message": f"Stack with id {name} does not exist"}},
                             "DescribeStacks")


@contextmanager
def pipe_transport(forced, argv, **kwargs):
    """Run both real protocol endpoints over pipes in place of the restricted SSH transport."""
    source, tx = os.pipe()
    rx, sink = os.pipe()
    with ThreadPoolExecutor(1) as pool, os.fdopen(source) as src, os.fdopen(sink, "w") as dst, \
            os.fdopen(tx, "w") as stdin, os.fdopen(rx) as stdout:
        def serve():
            with dst:
                alm.serve(src, dst, forced)
            return 0

        server = pool.submit(serve)
        yield Mock(stdin=stdin, stdout=stdout, wait=server.result)
