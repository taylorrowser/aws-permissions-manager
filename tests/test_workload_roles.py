"""Exercise the workload deployment contract from the plugin through approval and live IAM."""
import fnmatch
import json
import re
import subprocess

import pytest

from apm import pages, policy
from apm.broker import BrokerError
from test_apm import ACCOUNT, CLIENT, FakeCloudFormation, WebCase

PROJECT = "finance-app"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/apm-workloads/{PROJECT}/FinanceApp2-"
BOUNDARY = f"arn:aws:iam::{ACCOUNT}:policy/apm-workloads/{PROJECT}"
STACK = f"arn:aws:cloudformation:us-east-1:{ACCOUNT}:stack/FinanceApp2/*"
BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

CREATE = {"actions": ["iam:CreateRole", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"], "resources": [ROLE + "*"],
          "condition": {"ArnEquals": {"iam:PermissionsBoundary": BOUNDARY}}, "suggested_hours": 3}
LIFECYCLE = {"actions": list(policy.WORKLOAD_LIFECYCLE_ACTIONS), "resources": [ROLE + "*"],
             "condition": {"StringEquals": {"aws:PrincipalTag/project": PROJECT}}}
ATTACH = {"actions": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"], "resources": [ROLE + "*"],
          "condition": {"ArnEquals": {"iam:PermissionsBoundary": BOUNDARY, "iam:PolicyARN": [BASIC]}}}
PASS = {"actions": ["iam:PassRole"], "resources": [ROLE + "*"],
        "condition": {"StringEquals": {"iam:PassedToService": ["lambda.amazonaws.com"]}}}


class WorkloadFlowTests(WebCase):
    def ask(self, grants):
        return self.api("POST", "/api/requests", {"project": PROJECT, "grants": grants, "reason": "Deploy FinanceApp2"})

    def decide(self, rid):
        r = self.app.store.get(rid)
        return self.app.decide({"op": "approve", "id": str(rid), "digest": r["digest"], "hours-1": "3"})

    def test_workload_request_approval_expiry_and_narrowing(self):
        cfn = FakeCloudFormation()
        cfn.add("us-east-1", "FinanceApp2")
        cfn.add("us-east-1", "FinanceApp2Other", "some-stored-role")
        self.app.broker._cfn = cfn.client
        self.iam.managed_policies.add(BOUNDARY)
        status, r = self.ask([CREATE, LIFECYCLE, ATTACH, PASS,
                              {"actions": ["cloudformation:CreateStack", "cloudformation:UpdateStack"], "resources": [STACK]},
                              {"actions": ["s3:PutObject"], "resources": ["arn:aws:s3:::wl11-finance-app-assets/*"]}])
        self.assertEqual(status, 201, r)
        self.assertEqual(r["grants"][0]["condition"], CREATE["condition"])
        pending = self.app.store.get(r["id"])
        page = pages.request_pane(self.app, pending, [])
        self.assertIn("Create app roles under /apm-workloads/finance-app/FinanceApp2-*", page)
        self.assertIn("Required boundary", page)
        self.assertIn(BOUNDARY, page)
        self.assertIn("Broad", page)
        self.assertIn("lambda.amazonaws.com", page)

        self.assertIn("Approved", self.decide(r["id"]))
        doc = self.app.broker.grants(PROJECT)
        create, lifecycle, attach, passing, stack, assets = doc["Statement"]
        for s, g in [(create, CREATE), (lifecycle, LIFECYCLE), (attach, ATTACH), (passing, PASS)]:
            self.assertEqual(s["Resource"], g["resources"])
            for op, terms in g["condition"].items():
                self.assertEqual(s["Condition"][op], terms)
        self.assertIn("aws:CurrentTime", create["Condition"]["DateLessThan"])
        self.assertNotIn("Condition", assets)
        self.assertEqual(stack["Resource"], [STACK])
        approved = self.app.store.approved(PROJECT)
        self.assertTrue(self.app.broker.in_sync(PROJECT, approved))
        self.assertFalse(self.app.flagged(PROJECT))

        status, result = self.api("POST", "/api/remove", {"project": PROJECT, "grant": create["Sid"],
                                                         "actions": ["iam:PutRolePolicy"], "reason": "unused"})
        self.assertEqual(status, 200, result)
        updated = self.app.broker.grants(PROJECT)["Statement"][0]
        self.assertNotIn("iam:PutRolePolicy", updated["Action"])
        self.assertEqual(updated["Condition"], create["Condition"])
        self.assertNotEqual(pending["digest"], self.app.store.get(r["id"])["digest"])
        del updated["Condition"]["ArnEquals"]  # drift in IAM with the expiry still intact
        self.assertFalse(self.app.broker.in_sync(PROJECT, self.app.store.approved(PROJECT)))

    def test_missing_boundary_and_legacy_pass_role_stop_approval_before_changes(self):
        status, r = self.ask([PASS])
        self.assertEqual(status, 201, r)
        with self.assertRaisesRegex(BrokerError, "owner must create"):
            self.decide(r["id"])
        self.assertEqual(self.app.store.get(r["id"])["status"], "pending")
        self.assertFalse(self.iam.roles)
        self.iam.managed_policies.add(BOUNDARY)

        # A legacy approval predates the tightened validator, so seed it as persisted state.
        legacy = self.app.store.add(PROJECT, ["iam:PassRole"], ["*"], "legacy")
        self.app.store.set_status(legacy, "approved")
        self.app.broker.sync(PROJECT, self.app.store.approved(PROJECT))
        with self.assertRaisesRegex(BrokerError, "legacy PassRole"):
            self.decide(r["id"])
        self.assertNotIn({"Key": "apm-workloads", "Value": "enabled"}, self.iam.roles["apm-finance-app"]["Tags"])

        self.app.store.set_status(legacy, "revoked")
        with self.assertRaisesRegex(BrokerError, "legacy PassRole"):  # failed revocation in IAM still blocks
            self.decide(r["id"])
        self.app.broker.sync(PROJECT, [])
        self.assertIn("Approved", self.decide(r["id"]))

    def test_existing_stack_stored_role_still_blocks_workload_deploy(self):
        cfn = FakeCloudFormation()
        cfn.add("us-east-1", "FinanceApp2", "some-stored-role")
        self.app.broker._cfn = cfn.client
        status, r = self.ask([CREATE, {"actions": ["cloudformation:UpdateStack"], "resources": [STACK]}])
        self.assertEqual(status, 400, r)
        self.assertIn("stored role of stack FinanceApp2", r["error"])


@pytest.mark.parametrize("grant", [
    {**CREATE, "resources": [ROLE.replace("/finance-app/", "/other/") + "*"]},
    {**CREATE, "resources": [ROLE.replace("FinanceApp2-", "") + "*"]},
    {**CREATE, "resources": [ROLE + "*/Nested-*"]},
    {**CREATE, "resources": [ROLE + "?*"]},
    {**CREATE, "resources": [ROLE + "*", "*"]},
    {**CREATE, "condition": None},
    {**CREATE, "condition": {"ArnEqualsIfExists": {"iam:PermissionsBoundary": BOUNDARY}}},
    {**CREATE, "condition": {"ArnEquals": {"iam:PermissionsBoundary": BOUNDARY + "-other"}}},
    {**ATTACH, "condition": {"ArnEquals": {"iam:PermissionsBoundary": BOUNDARY,
                                          "iam:PolicyARN": ["arn:aws:iam::aws:policy/AdministratorAccess"]}}},
    {**PASS, "condition": {"StringEquals": {"iam:PassedToService": ["lambda.amazonaws.com", "ec2.amazonaws.com"]}}},
    {**PASS, "condition": {"StringEquals": {"iam:PassedToService": ["*"]}}},
    {**PASS, "condition": None},
    {**PASS, "resources": ["*"], "condition": None},
    {**CREATE, "actions": ["iam:DeleteRolePermissionsBoundary"]},
    {**CREATE, "actions": ["iam:PutRolePermissionsBoundary"]},
    {**CREATE, "actions": ["iam:Create*"]},
    {**CREATE, "actions": ["sts:AssumeRole"]},
])
def test_rejects_out_of_scope_workload_grants(grant):
    with pytest.raises(ValueError):
        policy.validate_request(PROJECT, grant["actions"], grant["resources"], "deploy",
                                condition=grant.get("condition"), account=ACCOUNT)


def test_exact_workload_cleanup_is_limited_to_the_project_and_delete_actions():
    target = ROLE + "Api"
    condition = {"StringEquals": {"aws:PrincipalTag/project": PROJECT}}
    actions = ["iam:DeleteRole", "iam:DeleteRolePolicy"]
    assert policy.validate_request(PROJECT, actions, [target], "recover", condition=condition,
                                   account=ACCOUNT)[2] == [target]
    for invalid_actions, invalid_resources, invalid_condition in [
        (["iam:TagRole"], [target], condition),
        (actions, [target, ROLE + "Migration"], condition),
        (actions, [target.replace(f"apm-workloads/{PROJECT}/", "")], condition),
        (actions, [target.replace(f"/{PROJECT}/", "/other/")], condition),
        (actions, [target.replace("role/apm-workloads/" + PROJECT + "/", "role/apm-workloads/" + PROJECT + "/nested/")], condition),
        (actions, [target], {"StringEquals": {"aws:PrincipalTag/project": "other"}}),
    ]:
        with pytest.raises(ValueError):
            policy.validate_request(PROJECT, invalid_actions, invalid_resources, "recover",
                                    condition=invalid_condition, account=ACCOUNT)


def evaluate(document, action, resource, **context):
    """Evaluate the action, ARN and condition operators used by the generated policies."""
    def resolves(pattern):
        return re.sub(r"\$\{([^}]+)\}", lambda m: context.get(m[1], "\0"), pattern)

    def matches(actual, patterns, wildcard=True):
        if not isinstance(patterns, list):
            patterns = [patterns]
        return any(fnmatch.fnmatchcase(actual, resolves(p)) if wildcard else actual == resolves(p) for p in patterns)

    def condition_matches(op, key, expected):
        if op == "Null":
            return ("true" if key not in context else "false") == expected
        if op == "ForAnyValue:StringEquals":
            return any(matches(value, expected, wildcard=False) for value in context.get(key, []))
        if op == "ForAllValues:StringNotEquals":
            return all(not matches(value, expected, wildcard=False) for value in context.get(key, []))
        if op.endswith("IfExists") and key not in context:
            return True
        return matches(context.get(key, "\0"), expected,
                       wildcard=op.removesuffix("IfExists").endswith("Like")) != ("Not" in op)

    effects = set()
    for s in document["Statement"]:
        if matches(action, s.get("Action", "*")) == matches(action, s.get("NotAction", [])):
            continue
        if matches(resource, s.get("Resource", "*")) == matches(resource, s.get("NotResource", [])):
            continue
        for op, terms in s.get("Condition", {}).items():
            if not all(condition_matches(op, key, value) for key, value in terms.items()):
                break
        else:
            effects.add(s["Effect"])
    return "Deny" if "Deny" in effects else "Allow" if "Allow" in effects else "ImplicitDeny"


def test_agent_boundary_independently_enforces_project_and_pass_destination():
    doc = policy.boundary(ACCOUNT)
    role = ROLE + "Api"
    context = {"aws:PrincipalTag/project": PROJECT, "aws:PrincipalTag/apm-workloads": "enabled",
               "iam:PermissionsBoundary": BOUNDARY, "iam:PolicyARN": BASIC,
               "iam:PassedToService": "lambda.amazonaws.com"}
    for action in ["iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PassRole"]:
        assert evaluate(doc, action, role, **context) == "Allow"
        assert evaluate(doc, action, role.replace(PROJECT, "other"), **context) != "Allow"
        assert evaluate(doc, action, role.replace("apm-workloads/", "apm-workloads-dev/"), **context) != "Allow"
        assert evaluate(doc, action, ROLE + "Sub/Api", **context) == "Deny"
        assert evaluate(doc, action, role, **{**context, "aws:PrincipalTag/apm-workloads": "off"}) != "Allow"
    for action in ["iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy"]:
        assert evaluate(doc, action, role, **{**context, "iam:PermissionsBoundary": "wrong"}) != "Allow"
    assert evaluate(doc, "iam:AttachRolePolicy", role, **{**context, "iam:PolicyARN": "AdministratorAccess"}) != "Allow"
    assert evaluate(doc, "iam:PassRole", role, **{**context, "iam:PassedToService": "ec2.amazonaws.com"}) != "Allow"
    assert evaluate(doc, "iam:PassRole", policy.role_arn(ACCOUNT, "other"), **context) == "Allow"
    for action in ["iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary"]:
        assert evaluate(doc, action, role, **context) == "Deny"


def test_workload_boundary_caps_identity_and_resource_policy_grants():
    doc = policy.workload_boundary(ACCOUNT, PROJECT)
    assert policy.size(policy.workload_boundary(ACCOUNT, "a" * 41)) <= 6144
    assert evaluate(doc, "s3:PutObject", "arn:aws:s3:::wl11-finance-app-site/site.js",
                    **{"aws:ResourceAccount": ACCOUNT}) == "Allow"
    assert evaluate(doc, "s3:GetObject", "arn:aws:s3:::wl11-finance-app-assets/site.zip") == "Deny"  # missing owner
    for action, resource in [
        ("iam:CreateRole", ROLE + "Role"),
        ("sts:AssumeRole", policy.role_arn(ACCOUNT, "finance-app")),
        ("organizations:ListAccounts", "*"),
        ("account:CloseAccount", "*"),
        ("billing:ListBillingViews", "*"),
        ("s3:PutObject", "arn:aws:s3:::apm-uploads/code.zip"),
        ("s3:PutBucketPolicy", "arn:aws:s3:::wl11-finance-app-site"),
        ("s3:GetObject", "arn:aws:s3:::other-app/logs"),
        ("s3:GetObject", "arn:aws:s3:::wl16-finance-app-test/site.js"),
        ("secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:other-app-db"),
    ]:
        assert evaluate(doc, action, resource, **{"aws:ResourceAccount": ACCOUNT}) == "Deny"
    dist = f"arn:aws:cloudfront::{ACCOUNT}:distribution/EXAMPLE"
    assert evaluate(doc, "cloudfront:CreateInvalidation", dist, **{"aws:ResourceTag/apm-project": PROJECT}) == "Allow"
    assert evaluate(doc, "cloudfront:CreateInvalidation", dist) == "Deny"
    key = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/example"
    assert evaluate(doc, "kms:Decrypt", key, **{"aws:ResourceTag/apm-project": PROJECT}) == "Deny"
    assert evaluate(doc, "kms:Decrypt", key, **{"aws:ResourceTag/apm-project": PROJECT,
                                               "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com"}) == "Allow"
    assert evaluate(doc, "ec2:CreateNetworkInterface", "*") == "Deny"


def test_default_secret_key_requires_project_secret_and_secrets_manager():
    doc = policy.workload_boundary(ACCOUNT, PROJECT)
    key = f"arn:aws:kms:us-east-1:{ACCOUNT}:key/example"
    context = {
        "kms:ViaService": "secretsmanager.us-east-1.amazonaws.com",
        "kms:ResourceAliases": ["alias/aws/secretsmanager"],
        "kms:EncryptionContext:SecretARN": f"arn:aws:secretsmanager:us-east-1:{ACCOUNT}:secret:wl11-finance-app-db-abcdef",
    }
    assert evaluate(doc, "kms:Decrypt", key, **context) == "Allow"
    assert evaluate(doc, "kms:Decrypt", key.replace(ACCOUNT, "000000000000"), **context) == "Deny"
    assert evaluate(doc, "kms:Encrypt", key, **context) == "Deny"
    for name in context:
        assert evaluate(doc, "kms:Decrypt", key, **{k: v for k, v in context.items() if k != name}) == "Deny"
    for name, value in [
        ("kms:ViaService", "s3.us-east-1.amazonaws.com"),
        ("kms:ViaService", "lambda.us-east-1.amazonaws.com"),
        ("kms:ResourceAliases", ["alias/aws/lambda", "alias/unrelated"]),
        ("kms:EncryptionContext:SecretARN", context["kms:EncryptionContext:SecretARN"].replace("wl11-finance-app-", "wl16-finance-app-test-")),
        ("kms:EncryptionContext:SecretARN", context["kms:EncryptionContext:SecretARN"].replace(ACCOUNT, "000000000000")),
    ]:
        assert evaluate(doc, "kms:Decrypt", key, **{**context, name: value}) == "Deny"
    assert evaluate(doc, "kms:Decrypt", key, **{
        "aws:ResourceTag/apm-project": PROJECT, "kms:ViaService": "s3.us-east-1.amazonaws.com",
    }) == "Allow"


def test_vpc_opt_in_confines_eni_mutations_even_for_directly_assumed_credentials():
    root = f"arn:aws:ec2:us-east-1:{ACCOUNT}:"
    vpc = root + "vpc/vpc-0123456789abcdef0"
    other = root + "vpc/vpc-1123456789abcdef0"
    doc = policy.workload_boundary(ACCOUNT, PROJECT, vpc)
    longest_vpc = root.replace("us-east-1", "ab-xxxxxxxxxxxxxxx-1") + "vpc/vpc-0123456789abcdef0"
    assert policy.size(policy.workload_boundary(ACCOUNT, "a" * 41, longest_vpc)) <= 6144
    with pytest.raises(ValueError, match="exact ARN"):
        policy.workload_boundary(ACCOUNT, PROJECT, root + "vpc/*")
    eni = root + "network-interface/eni-example"
    create = "ec2:CreateNetworkInterface"
    # Create authorizes the new interface and the requested subnet separately.
    assert evaluate(doc, create, eni) == "Allow"
    for target in [root + "subnet/subnet-example", root + "security-group/sg-example"]:
        assert evaluate(doc, create, target, **{"ec2:Vpc": vpc}) == "Allow"
        assert evaluate(doc, create, target, **{"ec2:Vpc": other}) == "Deny"
        assert evaluate(doc, create, target) == "Deny"
    for action in ["ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]:
        assert evaluate(doc, action, eni, **{"ec2:Vpc": vpc}) == "Allow"
        assert evaluate(doc, action, eni, **{"ec2:Vpc": other}) == "Deny"
        assert evaluate(doc, action, eni) == "Deny"
        assert evaluate(doc, action, eni, **{"ec2:Vpc": vpc, "lambda:SourceFunctionArn": "function"}) == "Deny"


@pytest.mark.parametrize("action", [
    "CreateNetworkInterface", "DeleteNetworkInterface", "AssignPrivateIpAddresses", "UnassignPrivateIpAddresses",
    "DescribeNetworkInterfaces", "DescribeSubnets", "DescribeSecurityGroups", "DescribeVpcs",
])
def test_lambda_preflight_without_resource_context(action):
    vpc = f"arn:aws:ec2:us-east-1:{ACCOUNT}:vpc/vpc-0123456789abcdef0"
    boundary = policy.workload_boundary(ACCOUNT, PROJECT, vpc)
    action = f"ec2:{action}"
    assert evaluate(boundary, action, "*") == "Allow"
    assert evaluate(boundary, action, "*", **{"aws:RequestedRegion": "us-west-2"}) != "Allow"
    assert evaluate(boundary, action, "*", **{"lambda:SourceFunctionArn": "function"}) == "Deny"
    assert evaluate(boundary, "ec2:RunInstances", "*") == "Deny"


def test_cli_preserves_conditions_over_http():
    from test_apm import ClientTests

    case = ClientTests()
    case.setUp()
    try:
        case.iam.managed_policies.add(BOUNDARY)
        result = subprocess.run([case.python, str(CLIENT), "request", "--project", PROJECT, "--reason", "deploy",
                                 "--for", "3h", "--grant", json.dumps(PASS)],
                                env=case.env, capture_output=True, text=True, check=True)
        assert "Request #1" in result.stdout
        case.approve_all()
        assert case.app.broker.grants(PROJECT)["Statement"][0]["Condition"]["StringEquals"] == PASS["condition"]["StringEquals"]
    finally:
        case.tmp.rmdir()
        case.doCleanups()
