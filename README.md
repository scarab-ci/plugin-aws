# plugin-aws

The AWS plugin for [Scarab](https://github.com/thulasi-ram/scarab-ci): a Step
that asks for a cloud identity gets a 15-minute AWS credential for one IAM
role. It uses [IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html),
so no AWS key is stored in Scarab, and AWS never calls your server.

Status: not released, and not yet tried against AWS. The first release waits
for a check in a sandbox AWS account. "Before the first
release", below, lists what is left.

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

**2. Role.** Its trust policy says which identity may take it, and in which
Environment. Save it as `trust-policy.json`:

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
          "aws:PrincipalTag/x509Subject/CN": "<cloud identity id>",
          "aws:PrincipalTag/x509Subject/OU": "<Environment id>"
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

Keep all three conditions:

| Condition | Without it |
|---|---|
| `aws:SourceArn` | a certificate from any other trust anchor in the account can take the role |
| `x509Subject/CN` | every certificate identity of the Scarab server can take the role, those of other Orgs included |
| `x509Subject/OU` | a Run with no Environment, on any branch, can take a role meant for an Environment |

A Scarab server has one CA for all its Orgs. The CN condition is what keeps
another Org on the same server out.

**Pin the OU to an Environment** for any role that can change something. The
Environment's approvals and its rules on refs then stand between a push and
the role.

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
  `GET /v1/orgs/<org>/environments/<name>`.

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

   Install it only once every Scarab server replica runs the release that has
   `exchange.host`, `response_headers` and `error_type_header`, or a later one.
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
   the placeholder, and the Environment's id as the OU:

   ```sh
   aws iam update-assume-role-policy --role-name deploy \
     --policy-document file://trust-policy.json
   ```

   Until then every Run gets `AccessDeniedException`.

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
  above, or pass `--region`.
- **One AWS identity per Step.** Two would set the same two variables, and
  Scarab refuses the launch.
- **Other credentials win.** The SDKs look at `AWS_ACCESS_KEY_ID` and at a web
  identity token before they look at a container credential. A Step that has
  either, for example through a ServiceAccount with an IRSA role, uses that
  one.
- **The CLI or SDK has to know `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`.** It
  came with EKS Pod Identity, at the end of 2023. An older one sends no token
  and gets a 401.

## Check the trust policy

A trust policy with a condition left out still works, for more Runs than you
meant, and nothing reports it. So check once that AWS refuses what it should.
Run `aws sts get-caller-identity` in a Step, as above, three times:

| Run | Identity | Expect |
|---|---|---|
| in the Environment | the one the role names | the role's ARN |
| in the Environment | a second one, created with the same settings and another name | `AccessDeniedException`: its id is another CN |
| in no Environment | one at Org or Project scope whose id is in the CN of the trust policy | `AccessDeniedException`: its OU is `none` |

- A second identity is how another Org or Project looks to AWS. Delete it
  afterwards.
- For an identity that is defined at an Environment, as in "Install", Scarab
  does the third check itself: a Run with no Environment that asks for it is
  not created.
- An identity at Org or Project scope can also be used in your other
  Environments. Run the third check in one of them too.

A refused Step does not start. The Run page says
`the cloud answered 403 (AccessDeniedException)`. "When it fails", below, says
where the longer reason is.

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
The plugin's own words are never on the page, since everyone who can view the
Run reads it.

**The longer reason** is in two logs, which an operator of the server can read:

- Scarab's server log, on the line `the step credential exchange failed`. Each
  backtick is a `'` there.
- The plugin's log, on the line `aws: no session`, with the identity's id and
  name.

| The longer reason | Look at |
|---|---|
| ``setting `trust_anchor_arn` is in region ...`` | the three region-bound settings have to name one region |
| ``settings `profile_arn` and `trust_anchor_arn` are in two AWS accounts`` | both ARNs |
| `AccessDeniedException: ...` | the trust policy's CN, OU and `aws:SourceArn`; that the profile lists the role; that the trust anchor and the profile are enabled; that the trust anchor holds the current CA |
| `ResourceNotFoundException: ...` | that the trust anchor and the profile exist in the identity's `region` |
| `ValidationException: ...` | the ARNs |
| `ThrottlingException: ...` | AWS allows 10 `CreateSession` calls a second per account and region by default |
| `HTTP <status> from AWS, with no error type: ...` | AWS answered and named no error; the Run page has the status alone |
| `the broker gave no answer within 10s ...` | the server's network path to `rolesanywhere.<region>.amazonaws.com` |
| `the broker refused ...` | the text is Scarab's own |

A reason that comes from AWS starts with AWS's error type. ARNs in AWS's message are replaced with
the name of the setting that holds them, and the message is left out when it
could hold part of the signed request.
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
is pinned to a Scarab release tag. To check against a local Scarab checkout,
put this in `.cargo/config.toml`, which git ignores:

```toml
[patch."https://github.com/thulasi-ram/scarab-ci"]
scarab-plugin = { path = "/path/to/scarab-ci/crates/scarab-plugin" }
```

The patch rewrites `Cargo.lock`. Do not commit that change:
`git checkout Cargo.lock` undoes it.

### Before the first release

1. **Pin a Scarab that can read the manifest.** `scarab-plugin` is at `v0.25.0`,
   which has no `exchange.host`, `response_headers` or `error_type_header`, so
   `tests/manifest.rs` and `tests/exchange.rs` do not compile against it. Once the Scarab change
   is on its `main`, and before the first push to `main` here, set the
   dependency in `Cargo.toml` to

   ```toml
   scarab-plugin = { git = "https://github.com/thulasi-ram/scarab-ci", rev = "<merge commit>" }
   ```

   and run `cargo update -p scarab-plugin`. Change `rev` to the `tag` of the
   Scarab release that has it. Until then CI cannot be green here, and an
   image must not be published.
2. In the repository's settings: turn on private vulnerability reporting
   (`SECURITY.md` points to it), and add a ruleset that lets only maintainers
   create `v*` tags, since a tag publishes a version.
3. After the first push to `main`, make the package `plugin-aws` public. GitHub
   creates it private, and a cluster cannot pull it then.
4. **Hold the first release (the first `v*` tag) for a live check** in a sandbox
   AWS account, with the `sha-<commit>` image:
   - run the three checks of "Check the trust policy";
   - confirm the error type AWS gives for each refusal, and for a wrong
     `profile_arn` and a wrong `trust_anchor_arn`. AWS's page for
     `CreateSession` lists none, so the names in "When it fails" and in
     `src/refusal.rs` come from its other calls. Correct both places;
   - check that each name arrives in the `x-amzn-errortype` header: it is on
     the Run page then. If AWS sends it in the body only, the page has the
     status alone, and the plugin's log still has the name.

## License

AGPL-3.0-only, as Scarab.
