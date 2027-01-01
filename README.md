# plugin-aws

The AWS plugin for [Scarab](https://github.com/thulasi-ram/scarab-ci): a Step
that asks for a cloud identity gets a 15-minute AWS credential for one IAM
role. It uses [IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html),
so no AWS key is stored in Scarab, and AWS never calls your server.

Status: tried on one live install against AWS, in December 2026. The identity
that a role names got the role, and still had it after 1000 seconds in a Step.
AWS refused another identity of the same Environment, a Run with no Environment,
a missing profile and a missing trust anchor. A plan before the approval, one
identity with a target per account, and a push to ECR work too. Read "Not checked
yet", below, before you give the plugin a role that can change something.

It needs Scarab 0.26.0 or later on every server of the install.

## How it works

1. At a Step's launch, and again at half the credential's life, Scarab asks
   the plugin for a credential.
2. The plugin makes a P-256 key. Scarab signs a 5-minute certificate for it.
3. The plugin signs one `CreateSession` request with the key and sends it
   through Scarab's broker. The broker forwards it only when every header and
   body field is what `manifest.json` declares.
4. The Step reads the credential over HTTP inside its own Pod, where the AWS
   CLI and SDKs look for it.

The key never leaves the plugin's memory, and each exchange makes a new one.
The plugin can reach the broker and nothing else.

## Set up AWS

You need the server's cloud identity keys in place first: see
[Cloud identities](https://thulasi-ram.github.io/scarab-ci/usage/cloud-identities/),
steps 1 and 2.

**1. Trust anchor.** It makes Scarab's CA one that AWS accepts certificates
from. Use the region you will give as the identity's `region`.

```sh
scarab identity export --ca > ca.pem

jq -n --rawfile ca ca.pem \
  '{sourceType: "CERTIFICATE_BUNDLE", sourceData: {x509CertificateData: $ca}}' > source.json

aws rolesanywhere create-trust-anchor --region us-east-1 \
  --name scarab --enabled --source file://source.json
```

**2. Role.** Its trust policy says which identity may take it. This one is for an
identity whose scope names an Environment, as in "Install". Save it as
`trust-policy.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "rolesanywhere.amazonaws.com" },
      "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
      "Condition": {
        "ArnEquals": {
          "aws:SourceArn": "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/<id>"
        },
        "StringEquals": {
          "aws:PrincipalTag/x509Subject/CN": "<cloud identity id>"
        }
      }
    }
  ]
}
```

```sh
aws iam create-role --role-name deploy \
  --assume-role-policy-document file://trust-policy.json
```

The new role may do nothing yet. Attach the permissions the Step needs, with
`aws iam attach-role-policy` or `put-role-policy`; `aws sts
get-caller-identity` needs none.

Which conditions the role needs depends on the identity's scope:

| The identity's scope | The trust policy pins |
|---|---|
| Environment, or Environment and Project | `aws:SourceArn` and the CN. The OU is an optional second lock |
| Org or Project | `aws:SourceArn`, the CN **and** the OU. All are required |

The OU says something else for an identity marked usable before approval: see
["A plan before the approval"](#a-plan-before-the-approval).

An identity whose scope names an Environment is given only in Runs that
Environment admits, so the CN is enough. Pinning the OU too still refuses the
credential after a fault in Scarab or a restored database gives it out elsewhere.

An identity at Org or Project scope is also given in Runs with no Environment.
Without the OU, anyone who can push a branch can take the role. Its
`StringEquals` is:

```json
"StringEquals": {
  "aws:PrincipalTag/x509Subject/CN": "<cloud identity id>",
  "aws:PrincipalTag/x509Subject/OU": "<Environment id>"
}
```

AWS cannot see the scope. Check it on the identity's page before you leave the
OU out.

| Condition | Without it |
|---|---|
| `aws:SourceArn` | a certificate from any other trust anchor in the account can take the role |
| `x509Subject/CN` | every certificate identity of the Scarab server can take the role, those of other Orgs included |
| `x509Subject/OU`, at Org or Project scope | a Run with no Environment, on any branch, can take a role meant for an Environment |

A Scarab server has one CA for all its Orgs. The CN condition is what keeps
another Org on the same server out.

For any role that can change something, **use an identity at an Environment's
scope**, or pin the OU to an Environment. The Environment's approvals and its
rules on refs then stand between a push and the role. For an identity marked
usable before approval only the rules on refs do, so never use one here.

The OU `none` admits every Run that has no Environment and builds the
repository's own code: any branch, in every Project the identity's scope
covers. So anyone who can push a branch to one of those repositories can use
the role. For an identity at Org scope, that is every repository in the Org. Give
such a role read-only or cache permissions, never deploy permissions.

- `aws:SourceArn` is the trust anchor's own ARN, the one with its id, never
  its alias ARN: AWS compares the first one. The identity's settings take the
  ARN with the id too, for the trust anchor and the profile.
- The CN is the identity's id, from `GET /v1/orgs/<org>/cloud-identities`. You
  get it when you create the identity, so create the role with a placeholder
  that matches nothing and fill it in afterwards.
- The OU is the Environment's id, from
  `GET /v1/orgs/<org>/environments/<name>`. For an identity usable before
  approval it is `before-approval-` and that id.

**3. Profile.** It lists the roles the trust anchor may give out. Use the trust
anchor's region and account.

```sh
aws rolesanywhere create-profile --region us-east-1 \
  --name scarab --enabled --role-arns arn:aws:iam::123456789012:role/deploy
```

Leave the profile's attribute mappings as AWS creates them: they are what puts
the CN and OU in the tags above. The plugin asks for 900 seconds, so the
session lasts 15 minutes whatever duration the profile has.

If the server reaches AWS through a VPC endpoint with a policy, the policy has
to allow `rolesanywhere:CreateSession`.

## Install

The operator first sets `plugins.enabled: true` in the Helm values; it is
`false` by default. Plugins need a cluster network (CNI) that enforces
NetworkPolicy.

1. **Install.** An org admin takes the manifest at a full commit of this
   repository, `github.com/scarab-ci/plugin-aws//manifest.json@<commit>`, and
   the image built from the same commit, pinned by digest. Read the digest
   with

   ```sh
   docker buildx imagetools inspect ghcr.io/scarab-ci/plugin-aws:sha-<commit>
   ```

   It is also in the summary of that commit's `image` workflow run. To check
   that the image was built from that commit:

   ```sh
   gh attestation verify --repo scarab-ci/plugin-aws --source-digest <commit> \
     oci://ghcr.io/scarab-ci/plugin-aws@<digest>
   ```

   The operator does not have to list the image in
   `plugins.trustedPublishers`: the plugin serves no public endpoint.

   Install it only once every Scarab server replica runs 0.26.0 or later.
   An older replica cannot read the manifest, and then cannot list any plugin.
   Before rolling the servers back to an older release, uninstall this plugin.
2. **Bind** the `rolesanywhere` connection. The form is filled in with
   `https://rolesanywhere.{region}.amazonaws.com`; bind it as it is. One
   installation then serves every region in the table below.
3. **Create the identity** on the org's **Settings → Cloud identities** page, or
   with `POST /v1/orgs/<org>/cloud-identities`. Like the bind, it asks for
   your passkey. `plugin` is the installation's name:

   ```json
   {
     "name": "deploy-aws",
     "environment": "production",
     "form": "certificate",
     "plugin": "aws",
     "settings": {
       "region": "us-east-1",
       "role_arn": "arn:aws:iam::123456789012:role/deploy",
       "profile_arn": "arn:aws:rolesanywhere:us-east-1:123456789012:profile/<id>",
       "trust_anchor_arn": "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/<id>"
     }
   }
   ```

   `region` is where the trust anchor and the profile are. It is not where the
   Step has to work.
4. **Put the identity's id in the role's trust policy**, as the CN, in place of
   the placeholder. For an identity at Org or Project scope, put the
   Environment's id as the OU too:

   ```sh
   aws iam update-assume-role-policy --role-name deploy \
     --policy-document file://trust-policy.json
   ```

   Until then every Run gets `AccessDeniedException`.

## Verify a release

The image of a release is signed with
[cosign](https://docs.sigstore.dev/cosign/), and has a build provenance (which
workflow built it, from which commit) and an SBOM for each platform. They help
you check that what you install is what this repository built. They do not say
that it has no bugs.

Releases up to `v0.1.2` have a build provenance, and no signature or SBOM: on them
only the `gh` command works.

There is no public key to fetch. The signature's certificate names the workflow
file and the tag it ran for, and GitHub vouches for both:

| | |
|---|---|
| Identity | `https://github.com/scarab-ci/plugin-aws/.github/workflows/image.yml@refs/tags/v<version>` |
| Issuer | `https://token.actions.githubusercontent.com` |

Use cosign 3.1.7 or later:

```sh
VERSION=X.Y.Z
DIGEST=$(docker buildx imagetools inspect "ghcr.io/scarab-ci/plugin-aws:$VERSION" --format '{{.Manifest.Digest}}')

cosign verify "ghcr.io/scarab-ci/plugin-aws@$DIGEST" \
  --certificate-identity "https://github.com/scarab-ci/plugin-aws/.github/workflows/image.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Add `--certificate-github-workflow-sha <commit>`, with the commit you install
`manifest.json` at, to check that the image was built from the same one. Then
install the image by the digest you checked.

The provenance and the SBOMs need the [GitHub CLI](https://cli.github.com/),
signed in:

```sh
gh attestation verify "oci://ghcr.io/scarab-ci/plugin-aws@$DIGEST" \
  --repo scarab-ci/plugin-aws \
  --cert-identity "https://github.com/scarab-ci/plugin-aws/.github/workflows/image.yml@refs/tags/v$VERSION"
```

Add `--predicate-type https://cyclonedx.org/bom` to check the SBOMs instead, and
`--format json` to get their text.

Images of main (`edge`, `sha-<commit>`) are signed too, with `@refs/heads/main`
at the end of the identity. A release is built again from the same commit, so its
digest is not the one of `sha-<commit>`. `sha-<commit>` is set before the image
is signed, and stays when the signing fails. `candidate-v<version>` is a
release's image before its scan: do not install it.

A release is scanned for known CVEs before its version tag is set, and the newest
release every Monday (`.github/workflows/image-scan.yml`).

## Use it in a Step

```yaml
environment: production
steps:
  - id: deploy
    image: amazon/aws-cli
    # The image's user is root, and Scarab starts no Step as root.
    security: { run_as_user: 1000 }
    identities: [deploy-aws]
    env:
      AWS_REGION: ap-south-1
    command: ["aws", "sts", "get-caller-identity"]
```

The Step gets `AWS_CONTAINER_CREDENTIALS_FULL_URI` and
`AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`. The AWS CLI and SDKs read them and
fetch the credential again before it expires.

- **The plugin does not set `AWS_REGION`.** Set it in the Step's `env:`, as
  above, or pass `--region`. A Step that got its role from a ServiceAccount on
  EKS had the region from there: the cluster set `AWS_REGION` and
  `AWS_DEFAULT_REGION` together with the role. Once the Step has an identity
  the cluster sets neither, and a call to a regional service fails: the SDK
  has no region.
- **One AWS identity per Step.** Two would set the same two variables, and
  Scarab refuses the Run when it is created. Scarab 0.29 and older refuse the
  Step's launch instead.
- **Nothing else in the Step may offer AWS credentials.** See the next section.
- **The CLI or SDK has to know `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`.** It
  came with EKS Pod Identity, at the end of 2023. An older one sends no token
  and gets a 401.

### Which credential the SDK takes

The AWS CLI and SDKs take the first credential they find, and the one from this
plugin is near the end of their list. The AWS SDK for Go looks in this order;
the AWS CLI differs in where it puts a profile:

| | Where the SDK looks | Who sets it in a Step |
|---|---|---|
| 1 | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` | the Pipeline, from a secret |
| 2 | `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` | EKS, for a ServiceAccount with an IAM role (IRSA) |
| 3 | a profile in an AWS config file | the repository or the image |
| 4 | `AWS_CONTAINER_CREDENTIALS_FULL_URI` | **this plugin** |
| 5 | the node's metadata service | the node |

So a Step with an IRSA role and an identity would call AWS as the IRSA role, and
nothing would say so. Scarab 0.26.0 keeps the two apart:

- **2.** A Step with `identities:` does not get the ServiceAccount that the
  install's placement baseline or default profile sets. A Step that names a
  placement profile with a ServiceAccount beside `identities:` is refused when
  the Run is created. A Step whose Pod still gets a cloud token, because the
  `default` ServiceAccount has a role, is refused at launch. See
  [The ServiceAccount a step does not get](https://thulasi-ram.github.io/scarab-ci/usage/cloud-identities/#the-serviceaccount-a-step-does-not-get).
- **5.** The chart closes the metadata service to Steps by default, on a cluster
  whose network enforces NetworkPolicy. So a Step whose identity was withheld
  has no credential, not the node's.
- **1 and 3 are yours.** Scarab does not look for access keys in `env:`, in a
  secret or in the image, or for a config file. Remove the keys when you move a
  Step to an identity.

`aws sts get-caller-identity` shows which role the Step has.

## Roles for more than one account

### One hub role for a plan

A plan reads many accounts and changes none. Give its Steps one identity, whose
role may do one thing: assume a read-only role in each account. That is the hub
role. The Steps below plan two accounts with the identity `tofu-plan`:

```yaml
- id: plan
  image: ghcr.io/acme/tofu-ci:<version>   # your own image, with tofu
  needs: [checkout]
  security: { run_as_user: 1000 }
  identities: [tofu-plan]
  matrix:
    dimensions:
      account: [staging, production]
  env:
    AWS_CONFIG_FILE: ci/aws-config
    AWS_PROFILE: plan-${{ matrix.account }}
    AWS_REGION: eu-west-1
  command: [tofu, plan]
```

The AWS config file names the role of each account. `credential_source =
EcsContainer` says where the first credential comes from: it is the SDKs' name
for the container credential this plugin gives.

```ini
# ci/aws-config
[profile plan-staging]
role_arn = arn:aws:iam::111122223333:role/tofu-plan
credential_source = EcsContainer
region = eu-west-1

[profile plan-production]
role_arn = arn:aws:iam::444455556666:role/tofu-plan
credential_source = EcsContainer
region = eu-west-1
```

It takes the place of a profile with `web_identity_token_file`. A provider or
backend with an `assume_role` block of its own needs no config file: it starts
from the container credential.

**Allow `sts:SetSourceIdentity` on both sides.** IAM Roles Anywhere sets a source
identity on the session, the certificate's CN, which is the cloud identity's id.
AWS carries it into every role assumed from there, and refuses a role that does
not allow it. The hub role's own policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
      "Resource": [
        "arn:aws:iam::111122223333:role/tofu-plan",
        "arn:aws:iam::444455556666:role/tofu-plan"
      ]
    }
  ]
}
```

The trust policy of the role in each account:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/scarab-tofu-plan" },
      "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
      "Condition": {
        "StringEquals": { "sts:SourceIdentity": "<cloud identity id>" }
      }
    }
  ]
}
```

The condition admits only a session that started with this identity, so anyone
else who can use the hub role cannot go on from it to this account.

The hub role itself is set up as in "Set up AWS", and the profile lists it. Its
trust policy names the identity's id. The Step above names no Environment, so
`tofu-plan` is at Org or Project scope: pin the OU too, as `none`, and keep the
role read-only. CloudTrail in each account shows the
identity's id as the source identity.

- Any Step with the identity can read every account the hub role reaches. In the
  Pipeline above, the staging Step could plan production. So keep the roles it
  assumes read-only, and remember that a plan can read secrets from the state.
- A session of an assumed role lasts at most an hour. The SDK takes a new one
  from the container credential, which Scarab keeps fresh.
- A tool built with the AWS SDK for Go v2 needs its `config` module at 1.27.34
  (September 2024) or later. An older one reads `EcsContainer` only from
  `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, which this plugin does not set.

We have not run a role chain against AWS.

### One role per Environment for an apply

An apply changes an account, so do not use a hub role for it. Make one role in
each account, and one identity for it, defined at that account's Environment:

| Environment | Cloud identity | Role | CN in the role's trust policy |
|---|---|---|---|
| `staging` | `tofu-apply` | `arn:aws:iam::111122223333:role/tofu-apply` | the id of staging's `tofu-apply` |
| `production` | `tofu-apply` | `arn:aws:iam::444455556666:role/tofu-apply` | the id of production's `tofu-apply` |

```yaml
environment: production
steps:
  - id: apply
    image: ghcr.io/acme/tofu-ci:<version>
    security: { run_as_user: 1000 }
    identities: [tofu-apply]
    env: { AWS_REGION: eu-west-1 }
    command: [tofu, apply, -auto-approve]
```

Both identities have the same name, and each Run gets the one of its
Environment. The production role then needs production's approval and allowed
refs, and a staging Run cannot take it: Scarab gives it the other identity, and
AWS refuses its certificate, whose CN is another id. You can pin the
Environment's id as the OU too, as a second lock.

A trust anchor and a profile belong to one account, and AWS's docs describe them
giving out roles of that account. So set up both in each account, every trust
anchor from the same `ca.pem`.

### A plan before the approval

This needs Scarab 0.33.0 or later on every server. In an Environment with
approvers, a Step that asks for an identity waits for the approval, so a plan
would wait too. An org admin can mark an identity **Usable before approval** when
creating it, at a scope that names an Environment. Use two identities and two
roles, and never the marked one for the apply:

| Cloud identity | Marked | Role | OU in its certificate |
|---|---|---|---|
| `tofu-plan` | yes | reads only | `before-approval-<Environment id>` |
| `tofu-apply` | no | changes the account | `<Environment id>` |

The role for the plan has this in its trust policy, beside `aws:SourceArn`:

```json
"StringEquals": {
  "aws:PrincipalTag/x509Subject/CN": "<id of tofu-plan>",
  "aws:PrincipalTag/x509Subject/OU": "before-approval-<Environment id>"
}
```

The role for the apply pins the id of `tofu-apply` and the plain Environment id.
AWS then refuses it the plan's certificate, whose CN and OU are others. Compare
with `StringEquals`: a `StringLike` on `*<Environment id>` matches both forms.

Anyone who can push to a ref the Environment allows can use the plan's role with
nobody asked. It reads the state, and the state can hold secrets. Scarab's docs
have [the whole Pipeline and what the mark gives
up](https://thulasi-ram.github.io/scarab-ci/usage/cloud-identities/#plan-before-approval-apply-after-it).

### One role per repository for a push to ECR

Scarab's [build library](https://github.com/scarab-ci/image) asks for a cloud
identity `registry` from version 0.4.0. Define one identity in each Project,
all with one name:

| Project | Cloud identity | The role may push to |
|---|---|---|
| `web` | `ecr-push` | `repository/web` |
| `api` | `ecr-push` | `repository/api` |

An org admin chooses `ecr-push` for `registry` once, on the library's page. No
Pipeline names it, and each push gets its own Project's role. These identities
are at Project scope, so each role pins the CN and the OU: the id of the
Environment that the push runs in.

The name resolves to the most specific scope that defines it. An `ecr-push` at
Org scope is what every Project without its own gets, so define none there
unless its role may push for every Project.

## Check the trust policy

A trust policy that lacks a condition it needs still works, for more Runs than
you meant, and nothing reports it. So check once that AWS refuses what it should.
Run `aws sts get-caller-identity` in a Step, as above:

| Run | Identity | Expect |
|---|---|---|
| in the Environment | the one the role names | the role's ARN |
| in the Environment | a second one, created with the same settings and another name | `AccessDeniedException`: its id is another CN |
| in no Environment, for an identity at Org or Project scope | the one the role names | `AccessDeniedException`: its OU is `none`, and the role pins an Environment's id |

- A second identity is how another Org or Project looks to AWS. Delete it
  afterwards.
- There is no third check for an identity that is defined at an Environment, as
  in "Install": Scarab does not create a Run with no Environment that asks for
  it. Nor for a role that pins the OU `none`, which is meant for such Runs.
- An identity at Org or Project scope can also be used in your other
  Environments. Run the third check in one of them too.

A refused Step does not start. The Run page says
`the cloud answered 403 (AccessDeniedException)`. "When it fails", below,
says what else the page can say, and where the longer reason is.

## Regions

| Regions | Supported |
|---|---|
| Commercial | yes |
| GovCloud (`us-gov-*`, `arn:aws-us-gov`) | accepted, not tested |
| China (`cn-*`, `arn:aws-cn`) | no: Roles Anywhere is on `amazonaws.com.cn` there, and the manifest declares one host, under `amazonaws.com` |
| Isolated regions, European Sovereign Cloud | no, for the same reason |

Scarab refuses an unsupported region or ARN when the identity is saved, since
it does not match the manifest's pattern. The FIPS hosts
(`rolesanywhere-fips.<region>.amazonaws.com`) do not fit the template: bind a
second installation to one of them as a fixed host. That is not tested either.

Everything about partitions is in `src/partition.rs`, and in `exchange.host`
and the four setting patterns of `manifest.json`. Change them together.

## When it fails

**The Run page** has what Scarab itself saw: the status of AWS's last answer and
AWS's name for the error, such as
`the cloud answered 403 (AccessDeniedException)`. The name is there when AWS
sends it in the `x-amzn-errortype` header. When AWS gave no answer, the page
says how far the exchange came. Scarab's docs list
[what it can say](https://thulasi-ram.github.io/scarab-ci/usage/cloud-identities/#when-an-exchange-gives-no-credential).
AWS answers 403 `AccessDeniedException` for a role it does not let the identity
take, a missing profile and a missing trust anchor. The plugin tells them apart
by AWS's message and sends Scarab one of three fixed reasons. Scarab
0.29.0 or later adds its own sentence for that reason to the page; an older one
shows the same line for all three. The plugin's own words and AWS's message are
never on the page, since everyone who can view the Run reads it.

| AWS's message | Reason | Look at |
|---|---|---|
| `Unable to assume role for role_arn` | `role_refused` | that the role exists; its trust policy: `aws:SourceArn`, the CN, and the OU if it pins one |
| `Invalid or empty profile provided` | `profile_not_found` | that the profile of `profile_arn` exists |
| `Specified Trust Anchor wasn't found` | `ca_registration_not_found` | that the trust anchor of `trust_anchor_arn` exists |
| any other | none | the table below |

**The longer reason** is in two logs, which an operator of the server can read:

- Scarab's server log, on the line `the step credential exchange failed`. Each
  backtick is a `'` there.
- The plugin's log, on the line `aws: no session`, with the identity's id and
  name. Only this one has AWS's message, in `aws_said`.

| The longer reason | Look at |
|---|---|
| ``setting `trust_anchor_arn` is in region ...`` | the three region-bound settings have to name one region |
| ``settings `profile_arn` and `trust_anchor_arn` are in two AWS accounts`` | both ARNs |
| `AccessDeniedException: ...` | what it says to check. When it names no single setting: that the profile lists the role; that the trust anchor and the profile are enabled; that the trust anchor holds the current CA |
| `ValidationException: ...` | the ARNs |
| `ThrottlingException: ...` | AWS allows 10 `CreateSession` calls a second per account and region by default |
| `HTTP <status> from AWS, with no error type: ...` | AWS answered and named no error; the Run page has the status alone |
| `the broker gave no answer within 10s ...` | the server's network path to `rolesanywhere.<region>.amazonaws.com` |
| `the broker refused ...` | the text is Scarab's own |

A reason that comes from AWS starts with AWS's error type. ARNs in `aws_said`
are replaced with the name of the setting that holds them, and the message is
left out when it could hold part of the signed request.
CloudTrail has a `CreateSession` event with AWS's side.

The plugin sends `CreateSession` once more when the first attempt failed within
4 seconds with a 500, 502 or 503, or without an answer. It asks for a
certificate once. Scarab retries the launch or refresh after that.

## Develop

```sh
cargo test
cargo clippy --all-targets --all-features -- -D warnings
docker build -t plugin-aws .
```

The tests need no AWS account and make no network calls.
`tests/signing_vectors.rs` says where its values come from.

The `scarab-plugin` dev-dependency (the manifest types and the exchange rules)
is pinned to a Scarab commit. To check against a local Scarab checkout,
put this in `.cargo/config.toml`, which git ignores:

```toml
[patch."https://github.com/thulasi-ram/scarab-ci"]
scarab-plugin = { path = "/path/to/scarab-ci/crates/scarab-plugin" }
```

The patch rewrites `Cargo.lock`. Do not commit that change:
`git checkout Cargo.lock` undoes it.

### Not checked yet

Do these in a sandbox AWS account, then correct this README and
`src/refusal.rs`, and release a new version:

- Run the role chain of "One hub role for a plan", once with
  `sts:SetSourceIdentity` and once without it in the second role's trust policy.
  Look up whether AWS asks for `sts:TagSession` there too.
- Run it again with another id in the second role's `sts:SourceIdentity`
  condition, and expect AWS to refuse it. AWS's docs say that the key is in the
  request of a chained role. We have not seen it.
- Take the plan's role of "A plan before the approval" with a marked identity, and
  expect AWS to refuse its certificate for the apply's role.
- Confirm the error types AWS gives for a request it cannot read and for too
  many calls. AWS's page for `CreateSession` lists none, so
  `ValidationException` and `ThrottlingException` in "When it fails" and in
  `src/refusal.rs` come from its other calls.

### Release

A `v*` tag publishes the image as that version: the tag's `image` workflow run
builds, scans and signs it, and then sets the version tags and `latest`. When
the scan finds a critical CVE with a fix, or a base image past its end of life,
the run fails and no version tag is set. Fix it on `main` and tag the next
version.

An org installs `manifest.json` at the tag's commit and the image built from the
same commit, so the GitHub Release names both: the commit, and the digest from
the summary of that run. Make it when the run is green.

`minimum_scarab_version` in `manifest.json` and the tag of `scarab-plugin` in
`Cargo.toml` name the same Scarab release, the oldest one that can read the
manifest. When the manifest starts to use something newer, raise both and run
`cargo update -p scarab-plugin`.

## License

AGPL-3.0-only, as Scarab.
