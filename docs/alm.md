# APM runner for temporary ALM V9 stacks

**Disabled by default. Hold activation.** DOC-8 Rev B PAR-499 (CI-83 in BL-14)
permits the isolated owner runner as an alternative to
`aws cloudformation deploy --role-arn` only for a fresh temporary Tier 3
Hosted dry run, proof build or approved qualification probe. Keep the
command route for credit. No production, retained deployments, upgrades,
updates, change sets or adoption.

[CLI deploy](https://docs.aws.amazon.com/cli/latest/reference/cloudformation/deploy.html)
can select UPDATE for an existing name. Even with `--no-execute-changeset`,
it provides no caller-selected create token for interrupted submission.
[ExecuteChangeSet](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_ExecuteChangeSet.html)
has no RoleARN parameter. On the runner route only the isolated runner
calls [CreateStack](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html)
directly. It alone calls [DeleteStack](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeleteStack.html)
except for [emergency deletion](#independent-fallback-and-release). Both calls
set RoleARN to the same `/alm-v9-cfn-exec` role. The runner cannot pass through
CLI options, change grants or detach resources.

## Owner prerequisites

Neither the standard nor this source grants access, deployment, test,
activation or spend authority. Require independent review of this exact
release. The lead must obtain and record separate prior stakeholder approvals
for runner deployment by the owner-admin, live tests (each stack-creating
probe separately) and activation after the lead checks all live evidence
for that path.
Before activation allow only those approved tests and their cleanup.
Obtain prior stakeholder approval for proof builds, live campaigns,
persistent costs, staging (including retention and removal) and each run's
emergency fallback. Record scope, cost ceiling, window, access and independent
cleanup before acting. Runner deployment, probes and proof builds earn no
verification credit.

The owner-admin must check current provider contracts and supply the lead
with evidence for each path, including isolation, role and permit checks, template
delivery, expiry and takeover with requester and machine lost. Qualify
the command, `TemplateBody` and `TemplateURL` paths separately before ordinary
use of each. Follow PAR-499 in order on fresh proof stacks. Demonstrate
deployment with ordinary teardown, then fenced takeover, then scheduled
sweep deletion after expiry. Advance only after success and Release.
On change suspend reliance, repeat affected and dependent stages in order
and obtain fresh activation approval for a changed runner path.
A probe may test only the new functions assigned to its stage.
Always prove the independent fallback first, including fencing, lost
replies, missing tags and effective access within budget and deadline.
On a failed stack probe invoke that fallback immediately.

1. Use one independent Linux host with synchronized time, trusted administration
   and persistent local storage. Agents must have no shell, host management,
   metadata, environment, filesystem or credential access there. Protect the
   runner and execution roles, their trust, policies, session sources, inputs
   and code against other writers for the entire run. Reserve the exact stack
   namespace against **all** alternate writers, including existing grants,
   sessions and change sets, with owner-enforced IAM denies or account isolation.
   Check that no project has overlapping grants. APM's stored-role checks do
   not recall already issued sessions. Do not enable without this isolation.
2. Use the APM account and us-east-1. Both operators must independently have working
   broker-issued temporary sessions for `/agents/apm-alm-v9`, trusted only to
   the APM broker and carrying the normal agent boundary. No stack-write or
   execution-role grant belongs on any agent. A blocked renewal still requires
   the owner to revoke conflicting grants in APM. Require the project role, the
   exact owner-bound SSH key and a matching one-use permit. The shared role,
   session names and APM keys alone do not identify an
   individual, and [GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
   proves session identity, not current grant scope.
3. Pre-create `/alm-v9-cfn-exec` with a single Allow for
   `sts:AssumeRole` to `cloudformation.amazonaws.com` only. Use scalar strings
   for Action and Principal.Service. The runner rejects arrays there. Restrict its policies
   and owner-managed permissions boundary to reviewed ephemeral resources.
   Only this role may create the project's roles. Constrain their names, trust,
   permissions boundaries and PassRole destinations. Keep the boundary policy
   ID and default version stable through cleanup.
4. Allocate a distinct temporary host role `/apm-alm-v9-runner` trusted only
   by that host. Never let agents assume, pass or configure it. Give it only
   the following per-run access, including any necessary renewal for cleanup.
   Align IAM expiry with the signed-off windows. Leave CreateStack and tagging
   disabled during cleanup. Review the [CloudFormation action table](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html)
   and [IAM condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html).

| Actions | Limit |
|---|---|
| iam:GetRole, iam:GetPolicy | GetRole on the exact agent and execution roles, GetPolicy on the execution boundary |
| iam:PassRole | Only the execution ARN, StringEquals iam:PassedToService = cloudformation.amazonaws.com |
| s3:GetObjectVersion (large creates only) | Exact approved object ARN and s3:VersionId, s3:ResourceAccount equal to the approved account, aws:RequestedRegion equal to us-east-1 |
| cloudformation:DescribeStacks, cloudformation:DescribeStackEvents | Exact stack name ARN ending in /* in this account and region |
| cloudformation:CreateStack | Same ARN, exact cloudformation:RoleArn and all three aws:RequestTag values, aws:CurrentTime before launch deadline |
| cloudformation:TagResource | Same ARN, only at CreateStack via cloudformation:CreateAction, same required request tags |
| cloudformation:DeleteStack | Exact stack ID once known, exact cloudformation:RoleArn and all three aws:ResourceTag values, independent cleanup deadline |

The owner can recover a missing ID with a status permit before granting delete.
Use DateLessThan for IAM deadlines. CloudFormation runs asynchronously beyond
submission. Expiry is no substitute for cleanup.

## Install and isolate

Install the reviewed APM revision on each end using the README virtualenv
procedure with `pip install .` from a clean release. On the runner use a
root-owned virtualenv at `/opt/apm` and a dedicated unprivileged service user
with no other login path. Only the owner may write `/etc/apm-alm-v9` and
its contents, readable by the service user. Give that user a private 0700
`/var/lib/apm-alm-v9` directory. Once, on first installation, create an empty
0600 `runs.db` there as that user with exclusive creation (`open(path, "xb")`).
Keep the database, lock and journal together. Never reset, clone or roll back
state. Missing state requires manual owner reconciliation.

The owner issues distinct restricted SSH keys to two different operators on
independent machines. Use the lowercase hex SHA-256 of each decoded SSH
public key blob (the base64 field, excluding options and comment). Verify
custody and the one-to-one mapping independently. In the owner-controlled
authorized_keys file put the corresponding prefix before each public key,
substituting the literal 64 hex digits. Never use a variable, a wrapper that
evaluates client input, SSH_ORIGINAL_COMMAND or a caller-selected command.

```text
restrict,command="/opt/apm/bin/python -I -m apm.alm serve requester <requester_id>"
restrict,command="/opt/apm/bin/python -I -m apm.alm serve cleanup <cleanup_id>"
```

Disable user environment, user rc, forwarding, TTY, other authentication and
client environment imports. Use a clean host environment with only the host's
temporary credential source. Pin the host key and dedicated identity in the
respective machine's SSH alias `apm-alm-v9` with strict host key checking, no
agent sharing, forwarding or multiplexing. Test that each key forces only its
own command. Reject duplicates, shared custody and alternate login paths.
The runner trusts this binding from sshd. It cannot inspect which public key
sshd accepted. Keep both identities fixed through reconciliation. Loss of a key
never authorizes assigning its ID to a replacement key or editing a run.
Require owner reconciliation if the reserved cleanup identity is unavailable.
Never log protocol lines or enable SDK debug logging.

## Approve one run

Review the exact UTF-8 template (1–1,048,576 bytes) and all parameters, defaults,
resources and IAM names. APM always acknowledges CAPABILITY_NAMED_IAM.
Exclude secrets, mutable dependencies, production references, transforms,
nested stacks, unreviewed code and all retention except the mandatory
Versions below. The owner must verify
the template semantics and immutable asset versions. The runner verifies the
approved bytes. Install them as `template` under the owner directory.

### Mandatory Version retention only

TR-415 requires both `DeletionPolicy: Retain` and `UpdateReplacePolicy: Retain`
on **every** `AWS::Lambda::Version`, even here. The owner-admin must check
both explicitly on every Version in the exact synthesized template and
exclude all other retained resources, including implicit retention. Block
launch if any check fails. A digest check cannot establish these semantics.
Never remove either policy to simplify cleanup. Never force deletion or
pass `RetainResources` to DeleteStack.

Before approving the manifest, inventory every expected Version by logical
ID, function and immutable code identity. Check the baseline and plan for
failure and rollback too. Require prior explicit authority within this run
for each disposition, accountable owner, retention duration, independent
inventory and reconciliation, cost ceiling and any continuing spend or
eventual removal. Prove actual provider behavior, visibility and cleanup
on the proposed path before reliance. If the parent function disappears,
verify what actually survives. A policy or DELETE_COMPLETE alone proves
no disposition. Record physical identities when known and account for
each Version and its charges at release. Hold on unexplained differences.
This exception gives neither the runner nor agents new rights.

### Lock intent before issuing access

The lead reserves the sole slot across routes and families. Require proven
read-only preflight, complete inventory, serialized sweeps, a final absence
check and exclusive name reservation. Block admission on unknowns, existing
temporary stacks, pending writes or outstanding intents. Reserve time and
approved spend including outstanding charges through cleanup, settlement
and writer session expiry. Recheck reserves at submission. Use the tighter
applicable limit, including two hours for V9 CI. Never extend expiry.

On independent equipment the owner-admin privately generates `create_token`
once as `"apm-" + secrets.token_hex(24)` with Python's OS-backed randomness.
Reserve it uniquely across names and runs in durable owner records. Never
derive it from a name, nonce or clock, print it, reuse it or let an operator
choose it. The runner checks format and journal reuse, not entropy.

The operator records the planned deployment. Before locking the manifest,
the owner-admin privately completes and freezes the exact intent record.
Include operation, runner route, run and approval, authorized
creator, reservation, account, region, stack name, execution role, tags,
deployment start and expiry, both operator bindings, template digest and
staging version if any, parameters, immutable inputs, token, cleanup and
retention plan, authority and reserves. Set `intent_sha256` to the hash of
those exact bytes. Store the final manifest and its digest alongside that
record, outside the hashed bytes. The owner-admin's recorded manifest
approval starts the lifetime. Keep that timestamp fixed through readback
and launch. Record actual submission and later evidence separately.

Install `manifest.json` in the owner directory using these fields and the size rule below. Replace placeholders
privately. Use IAM RoleId values, the managed policy's PolicyId and
DefaultVersionId. Use whole-second ISO timestamps with an explicit offset.
The SHA-256 values are lowercase hex over exact file bytes including newlines.

```json
{
  "project": "alm-v9", "account": "<account>", "region": "us-east-1",
  "agent_id": "<project role ID>", "runner_id": "<host role ID>",
  "requester_id": "<original requester key digest>", "cleanup_id": "<independent worker key digest>",
  "execution_id": "<execution role ID>",
  "execution_arn": "arn:aws:iam::<account>:role/alm-v9-cfn-exec",
  "boundary_arn": "arn:aws:iam::<account>:policy/<boundary>",
  "boundary_id": "<policy ID>", "boundary_version": "<version>",
  "kind": "ci", "run_id": "<fresh-run-id>",
  "create_token": "apm-<48 lowercase hex digits>", "intent_sha256": "<intent digest>",
  "approved_at": "<approval time>", "expires_at": "<absolute expiry>",
  "template_sha256": "<digest>", "parameters": {}
}
```

The stack is `alm-v9-ci-<run_id>` or `alm-v9-pb-<run_id>`. Use alphanumeric
segments separated by single hyphens. For V9 CI creation, omit `minutes`
for the 120-minute default or set it to the integer `120`. DOC-20 PAR-1463
sets the two-hour limit retained by DOC-8 Rev B PAR-499. Use `pb` for a
proof or stack-creating qualification probe. Set explicit positive integer
`minutes` within the approved proof window or separately approved probe
window. For an expiry probe leave the full cleanup reserve after expiry.
Expiry must equal locked manifest approval plus that duration.
The complete tag set is `alm:ephemeral=true`, `alm:run_id=<run_id>` and
`alm:expires_at=<expires_at>`. Keep the original manifest for every operation.
If the journal already records a longer CI run accepted by the earlier
runner, preserve its exact manifest and expiry. Only status and deletion
remain available, each with fresh authority, including after expiry.
Never extend, relaunch or adopt the run.

### Template size and private staging

For 1–51,200 bytes omit `template_s3`. The runner sends only `TemplateBody`.
For 51,201–1,048,576 bytes the owner must already have staged the identical
uncompressed file. Add exactly one field to the manifest before hashing it.

```json
"template_s3": {"bucket": "<private bucket>", "version_id": "<raw immutable version ID>"}
```

Use a private, versioning-enabled general purpose bucket in the approved
account and us-east-1. Use a single 3–63 character DNS label with lowercase
letters, digits and single separating hyphens. Exclude [reserved names](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html),
aliases, access points, labels ending in a hyphen and 12 digits, and account
regional suffixes. Use exactly
`alm-v9/<full stack name>/<template_sha256>.json`. Supply the raw non-null
version ID, never a URL, key, presigned request or escaped value. The runner
accepts 1–1,024 ASCII letters, digits and `._~+=/-`, excluding leading or
doubled slashes and dot segments. The full encoded URL must fit 1,024 characters.

After authorization and name checks the runner uses its frozen session for
one regional [GetObject](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
with the approved version ID and expected bucket owner. It checks the returned
version, length and exact bytes against the digest-verified local file.
It rechecks approval before committing intent and sends [CreateStack](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateStack.html)
only the [versioned template URL](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stack.html)
`https://<bucket>.s3.us-east-1.amazonaws.com/<key>?versionId=<once-encoded ID>`.
Status and delete need neither S3 access nor the local template.

The owner must independently enforce and verify all of the following before use.

- Block public access. Reserve the bucket name and key namespace against
  deletion, reuse and competing writers. Keep the exact version immutable
  and readable through asynchronous processing and reconciliation. Protect
  versioning, ownership, policies and lifecycle rules throughout. The
  runner's owner check cannot bind CloudFormation's subsequent fetch.
- Restrict the runner and required CloudFormation read access to
  `s3:GetObjectVersion` on `arn:aws:s3:::<bucket>/<key>` with the exact
  version, account and region conditions above. Verify the actual fetch
  principal and policy before activation. No unversioned read, list, write,
  staging or management permissions. Grant agents no artifact access.
- Obtain separate approval for artifact retention and cleanup. Arrange
  independent owner cleanup even if launch fails or access expires.
  Neither the runner nor the agent manages the artifact.

### Owner proof before a create permit

Before issuance the owner-admin ensures two independent durable records,
one accessible to the reserved cleanup worker and one to the owner-admin
without the worker. Both must survive loss of the requester, lead, harness,
runner host, journal, permits and replies. Preserve the exact intent,
locked manifest, creation token and the full authorization and recovery
evidence. Restrict access to authorized custodians. Keep private contents
out of messages, logs, reports and the runner protocol. Verify worker access on
independent equipment and exercise takeover with the original machines
offline. Maintain independent monitoring, renewable short-lived APM access
and owner availability through release. Separately verify read-only inventory
and narrowly authorized owned-artifact cleanup for both operators. The
worker cannot create or tag by any path. Staging remains owner-only.

Read back **both** committed copies from their independent stores. Compare
exact bytes, recomputed hashes, token, creator, scope, reservation and
recovery plan against each other and the installed manifest. Stop on any
gap. Arrange independent provider evidence capture of submission, creator,
original tags, root creation events and immutable stack ID even without a
reply. Append the ID as soon as known. Preserve evidence through release
and the approved retention period.

Only after this readback may the owner-admin install `preserved.json`
atomically in the owner directory, separate from the manifest and permit.
Require owner-only write access to the file, directory and ancestors, no
links or alternate writers, runner read-only access and no agent access.
Its installation attests to both successful independent readbacks. Reserve
the fresh create permit nonce now. Use whole-second times, with readback
at or after approval and no later than permit issue. The receipt must
cover the permit and end no later than expiry or 15 minutes from approval,
whichever comes first.

```json
{
  "manifest_sha256": "<locked digest>", "intent_sha256": "<intent digest>",
  "create_token": "<exact reserved token>", "nonce": "<create permit nonce>",
  "read_back_at": "<completed readback>", "until": "<exclusive deadline>"
}
```

Read back this installation, preserve it independently and bind its exact
file hash into the create permit. A replacement permit requires fresh
readback, nonce, receipt and client pin. The runner trusts the protected
owner attestation. It cannot inspect the independent stores, prove their
durability, enforce filesystem administration or detect a dishonest owner.
If evidence or authority changes, withdraw creation under the journal
lock, fence writers and reconcile. Never rely on a file change to recall
an in-flight operation.

### One operation

Separately install `permit.json` atomically for one invocation. Use a fresh
random nonce (32 lowercase hex characters, exactly the one reserved on the
receipt for create) and the original manifest file digest.
Choose exactly one of `create`, `status` or `delete`. Authorize at most 15
minutes from issuance. Launch must also end within the first 15 minutes
after run approval. Status and cleanup can be issued before or after expiry.
For scope `requester` use exactly the manifest's requester_id and allow create,
status or delete. For scope `cleanup` use exactly cleanup_id and allow only
status or delete. Each permit authorizes just one operation for that key.
Use a fresh nonce across **all** callers and operations, including polls,
replacements, takeover, event recovery and retries. The runner refuses
obsolete manifest, permit and protocol formats with no fallback.

```json
{
  "manifest_sha256": "<digest>", "operation": "create",
  "receipt_sha256": "<exact preserved.json digest>",
  "caller_id": "<original requester key digest>", "scope": "requester",
  "issued_at": "<permit time>", "until": "<exclusive deadline>", "nonce": "<nonce>"
}
```

Use `receipt_sha256` only for create. Omit it for status and delete.
Both require the original locked manifest and fresh authorization even
after run expiry. Neither consults the receipt. After template validation
the runner repeats the existing role and boundary reads before admission.
These observations cannot exclude racing changes. Maintain owner isolation.
Creation rechecks the receipt and exact permit after committing the name, manifest digest, token
and nonce, immediately before submission. A stop at this point still
burns the reservation. Treat the outcome as unknown and never replay.

## Request and recover

Use the existing APM plugin's `get_aws_credentials` for `alm-v9` or `apm use alm-v9`.
Use separate temporary sessions for the two operators. Give the authorized
operator the manifest digest and operation. On that operator's own machine
the owner atomically installs the following signing expectations in
`/etc/apm-alm-v9/operator.json` for each invocation. Use an owner-controlled
file and directory. Compute permit_sha256 over the exact installed permit
bytes including any newline. Keep the permit itself on the runner.

```json
{"scope":"cleanup","caller_id":"<cleanup key digest>","permit_sha256":"<exact permit digest>"}
```

This example is for cleanup. For creation use the requester's matching pin.
The client sends only operation, manifest digest and permit digest over SSH.
The local pin limits what it signs. Authority comes from the owner's forced
command, locked manifest, matching permit and verified role proof.
Run the matching command once per permit.

```sh
python -I -m apm.alm request create "$MANIFEST_SHA256"
python -I -m apm.alm request status "$MANIFEST_SHA256"
python -I -m apm.alm request delete "$MANIFEST_SHA256"
```

The owner host locks the journal and rejects a spent nonce before issuing
a challenge or contacting AWS. Overlapping requests fail without spending
the waiting permit. The owner can withdraw an unused permit by removing it
or replacing it atomically. A submitted operation can still finish.

The client checks a fresh 60-second challenge against the requested operation,
manifest digest, pinned scope, caller ID and permit digest before signing with
the APM profile. The v2 challenge includes all five values and a fresh 32-byte
random value. The permit digest binds the nonce, issue time and exclusive
deadline. The runner checks the exact grant before and after proof verification
and again before committing authorization. Replacing even the deadline alone
invalidates the exchange. Serialize owner changes with submission using the
same journal lock and drain in-flight work before relying on withdrawal.
The runner reconstructs the fixed regional STS request,
checks both assumed role identities, live trust and boundaries, and freezes
one temporary runner session per invocation. Only stack status comes back.
Check for CREATE_COMPLETE and later DELETE_COMPLETE with fresh status permits.

A timeout or missing response is **unknown**. Never relaunch the same name.
APM commits intent before submission. If no ID was saved, recovery requires
the matching root creation [event token](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackEvent.html)
and matching name, ARN, role and tags. A recovered ID and its status or
delete permit are committed together after rechecking authorization.
Wait for creation or rollback to settle. Under separate run-specific
authority clear owned aliases and bucket contents before deletion by exact ID.
On DELETE_FAILED due to VPC Lambda interfaces retry once after verified
detachment. Otherwise stop for owner-admin reconciliation. Retry once per
separately authorized and recorded dependency removal, never twice on the
same evidence. Recheck identity, route and authority with fresh permits
for every runner call. No force or retain options.
Missing events, unknown stacks, drift, lost state or blocked authentication
require owner intervention. Never adopt a lookalike. The runner schedules no
sweep. Arrange independent cleanup coverage before launch.

### Independent fallback and release

Start teardown on every exit. On interruption, loss of coverage, threatened
reserves or uncertain outcome, stop work, block admission and alert the
lead and owner-admin immediately. Fence original writers, including issued
sessions, permits, queued operations and change sets. Verify the fence,
settle writes and reconcile intent. Use the reserved worker on the sound
runner with fresh permits. Never wait for expiry, a sweep or the requester
except for the expressly approved, bounded handoff or timer observation
in the last two qualification probes under PAR-499. Fence the requester
immediately even then. Keep both monitors, fallback and cleanup reserve.

If ordinary cleanup is unavailable or a stack probe fails, only the
distinct owner-admin acts under that run's separately proven emergency
authority through the project's access manager, outside this code and
independent of all operators, lead and runner state. Fence all other
writers first. Match independent evidence to creator, route, reservation,
run, account, region, name, execution role, immutable ID, original manifest
and token on the provider root creation event. Verify all tags. Only that
owner may resolve unreliable tags by matching every original value against
independent provider records and proving continuous exclusive ownership.
On doubt hold the slot and delete nothing. Skip the stack call on proven
absence or completed deletion. Otherwise wait for settlement, clear owned
aliases and bucket contents under separate authority and allow only ordinary
DeleteStack by that exact ID with the same RoleARN. Repeat independent
checks for each permitted retry. This creates no emergency agent path.

Before release fence all writers, prevent stale reauthorization, wait out
sessions and in-flight actions, prove no creation or confirm DELETE_COMPLETE
independently and reconcile every intent, object, artifact and Version.
Repeat combined inventory. Keep admission closed until no temporary stack,
pending write or unexplained remnant remains. Report time, costs, evidence
and all remnants to the lead. Never reuse the name or token.

To stop, withdraw the permit and SSH access, drain in-flight operations and
reconcile every intent. Preserve access for approved cleanup. Then revoke
runner permissions and reinstall the prior reviewed APM release, preserving
the journal. No hosted deployment or plugin rollback is required. Offline tests
do not qualify real IAM, SSH, STS header handling, CloudFormation, detachment,
or the ALM procedure. Verify these separately before enabling real runs.
