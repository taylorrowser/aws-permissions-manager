# Deploying CDK workloads through APM

An approved workload grant lets a project deploy and maintain bounded Lambda
execution roles. It does not give the project a CloudFormation service role or
access to CDK bootstrap roles. An owner reserves the IAM path for bounded roles
created through this workflow.

| FinanceApp2 production contract | Value |
|---|---|
| APM project | `finance-app` |
| IAM role path | `/apm-workloads/finance-app/` |
| IAM role name prefix | `FinanceApp2-` |
| Role resource ARN | `arn:aws:iam::<acct>:role/apm-workloads/finance-app/FinanceApp2-*` |
| Permissions boundary | `arn:aws:iam::<acct>:policy/apm-workloads/finance-app` |
| `iam:PassedToService` | `lambda.amazonaws.com` |
| Stack resource ARN | `arn:aws:cloudformation:us-east-1:<acct>:stack/FinanceApp2/*` |

Nonprod APM stages use `/apm-workloads-<stage>/` for both the role path root and
the policy path. This keeps the shared agent boundary of each stage confined to
its own IAM namespace.

## Owner setup

Deploy APM as described in [the deployment contract](deployment.md). For each
new workload project, create its managed boundary once with your owner AWS
profile. The broker can check the policy on approval and cannot create or
change it. Keep it attached for the lifetime of the app roles. Reserve the path
for that project's bounded roles, including when using owner credentials.

```sh
apm-admin workload-boundary --project finance-app --account "$ACCOUNT" > workload-boundary.json
aws iam create-policy --profile "$OWNER_PROFILE" --path /apm-workloads/ \
  --policy-name finance-app --policy-document file://workload-boundary.json
```

For an existing boundary, use a new IAM policy version to apply intentional
updates. The renderer grants the project ceiling for S3 in same-account
`wl11-finance-app-*` buckets, logs under `/aws/lambda/wl11-finance-app-*`, Data API on
same-account `wl11-finance-app-*` clusters and reads of `wl11-finance-app-*` secrets.
Tag CloudFront distributions used for invalidations and customer-managed KMS
keys used for S3 or Secrets Manager decrypt with `apm-project=finance-app`.
The AWS-managed `aws/secretsmanager` key can decrypt only through Secrets
Manager, and only when KMS's `SecretARN` encryption context names a same-account
secret under the project prefix. The ceiling also
uses the prefix format `wl<project-name-length>-<project>-` to separate
projects with overlapping names. The execution role's policies should still
name only the resources it actually needs.

For a VPC Lambda, render the boundary with `--vpc-arn <project-vpc-arn>`.
Use a dedicated project VPC. Lambda checks ENI permissions against a wildcard
resource before attaching the function. EC2 then authorizes real requests
against concrete resources. The boundary rejects other regions and explicitly
denies operations on existing interfaces, or creation against subnets and
security groups, when the EC2 VPC context is missing or differs from the
dedicated VPC. EC2 checks a new interface separately from its subnet and
security groups. The boundary denies EC2 access to function code using
`lambda:SourceFunctionArn`. Lambda uses the directly assumed execution role
for provisioning, so the boundary does not rely on a forwarded-access
session key such as `aws:CalledVia`. Keep the role trust and `PassRole`
restricted to Lambda. The default boundary has no EC2 access. Provision
the VPC before rendering its boundary. [Lambda VPC permissions](https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html) · [EC2 authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_ec2.html)

If the dashboard reports a legacy PassRole grant, revoke the old grant first
and wait for it to disappear from the project. If needed, replace it with a
grant explicitly on the intended agent role ARN under `/agents/`.

## Request permissions

Call `request_permissions` from the updated plugin with the following
arguments. Substitute the account and staging bucket before requesting. Include
the managed-policy grant only when the synthesized template attaches a listed
policy. The example includes both AWS Lambda policies for apps with VPC
functions. Use just the basic execution policy when that's all the template
attaches. Each grant gets its own expiry, including the four IAM action sets. A cleanup-only grant for `iam:DeleteRole` and `iam:DeleteRolePolicy` can use one exact role ARN in the project path with the same principal-tag condition as the lifecycle grant.
The `apm request` CLI also accepts each of these grant objects as a JSON
argument to `--grant`.

```json
{
  "project": "finance-app",
  "reason": "Deploy FinanceApp2 with bounded Lambda execution roles and publish its CDK assets.",
  "duration": "3h",
  "grants": [
    {
      "actions": ["iam:CreateRole", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"],
      "resources": ["arn:aws:iam::<acct>:role/apm-workloads/finance-app/FinanceApp2-*"],
      "condition": {
        "ArnEquals": {"iam:PermissionsBoundary": "arn:aws:iam::<acct>:policy/apm-workloads/finance-app"}
      }
    },
    {
      "actions": ["iam:DeleteRole", "iam:DeleteRolePolicy", "iam:GetRole", "iam:GetRolePolicy", "iam:TagRole",
                  "iam:UntagRole", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"],
      "resources": ["arn:aws:iam::<acct>:role/apm-workloads/finance-app/FinanceApp2-*"],
      "condition": {"StringEquals": {"aws:PrincipalTag/project": "finance-app"}}
    },
    {
      "actions": ["iam:AttachRolePolicy", "iam:DetachRolePolicy"],
      "resources": ["arn:aws:iam::<acct>:role/apm-workloads/finance-app/FinanceApp2-*"],
      "condition": {
        "ArnEquals": {
          "iam:PermissionsBoundary": "arn:aws:iam::<acct>:policy/apm-workloads/finance-app",
          "iam:PolicyARN": [
            "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
          ]
        }
      }
    },
    {
      "actions": ["iam:PassRole"],
      "resources": ["arn:aws:iam::<acct>:role/apm-workloads/finance-app/FinanceApp2-*"],
      "condition": {"StringEquals": {"iam:PassedToService": ["lambda.amazonaws.com"]}}
    },
    {
      "actions": ["cloudformation:CreateStack", "cloudformation:UpdateStack", "cloudformation:DescribeStacks",
                  "cloudformation:DescribeStackEvents", "cloudformation:GetTemplate"],
      "resources": ["arn:aws:cloudformation:us-east-1:<acct>:stack/FinanceApp2/*"]
    },
    {
      "actions": ["s3:GetBucketLocation", "s3:ListBucket"],
      "resources": ["arn:aws:s3:::wl11-finance-app-<asset-bucket>"]
    },
    {
      "actions": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "resources": ["arn:aws:s3:::wl11-finance-app-<asset-bucket>/*"]
    }
  ]
}
```

CloudFormation uses the project's credentials, so ordinary deployment actions
for the synthesized Lambda, buckets, network, database and other resources
need their own scoped grants. The IAM role grant does not supply those actions.
Confirm any needed AWS service-linked roles already exist. For example, a first
RDS deployment may require the owner to provision its RDS service-linked role.
APM still refuses writes to an existing stack that has a stored service role.

## CDK synthesis and deploy

Use a pre-existing project staging bucket. The deployer's upload permissions
can also target a CDK staging bucket, but `BucketDeployment` runs in Lambda
and can only read from a same-account bucket under the workload boundary's
project prefix. Include the actual bucket name in `fileAssetsBucketName`.
Name the app buckets and secrets accordingly. Set explicit log group names
under `/aws/lambda/wl11-finance-app-`. Pass such a group as the `logGroup`
option on `BucketDeployment` so its generated publisher can write logs.
Name Lambda functions `wl11-finance-app-*` when they use the default Lambda
log group. Tag the distribution consumed by `BucketDeployment` as above.

Set the boundary in the stack props on current CDK v2
(`permissionsBoundary: PermissionsBoundary.fromArn(...)`). This is the public
API for applying the boundary across the stack, including CDK-generated roles.

```ts
import {
  App, Aspects, CliCredentialsStackSynthesizer, PermissionsBoundary,
  Stack, aws_iam as iam,
} from "aws-cdk-lib";
import type { IConstruct } from "constructs";

const app = new App();
const account = process.env.CDK_DEFAULT_ACCOUNT!;
const stack = new Stack(app, "FinanceApp2", {
  env: { account, region: "us-east-1" },
  synthesizer: new CliCredentialsStackSynthesizer({
    fileAssetsBucketName: "wl11-finance-app-assets",
    generateBootstrapVersionRule: false,
  }),
  permissionsBoundary: PermissionsBoundary.fromArn(
    `arn:aws:iam::${account}:policy/apm-workloads/finance-app`,
  ),
});
Aspects.of(stack).add({
  visit(node: IConstruct) {
    if (node instanceof iam.CfnRole) {
      node.path = "/apm-workloads/finance-app/";
      node.roleName = `FinanceApp2-${stack.getLogicalId(node)}`.slice(0, 55)
        + node.node.addr.slice(-8);
    }
  },
});
```

For explicitly defined roles, set `path` and `roleName` in the role props
instead. Check the synthesized template for every `AWS::IAM::Role` (including
the BucketDeployment provider), and for the expected bucket in the assets
manifest. Use unique role names across the account. Keep the boundary and role
names stable across stack updates.

Use the `apm-finance-app` profile obtained with `get_aws_credentials`. Deploy
with `cdk deploy FinanceApp2 --method direct --profile apm-finance-app`.
Omit `--role-arn` and the default bootstrap synthesizer. Named IAM resources
require CloudFormation's `CAPABILITY_NAMED_IAM` acknowledgement, which the CDK
CLI supplies on deploy.
