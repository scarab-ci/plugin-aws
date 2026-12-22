# plugin-aws

The AWS plugin for [Scarab](https://github.com/thulasi-ram/scarab-ci): a Step
that asks for a cloud identity gets a 15-minute AWS credential for one IAM
role. It uses [IAM Roles Anywhere](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/introduction.html),
so no AWS key is stored in Scarab, and AWS never calls your server.

Status: not released, and not yet tried against AWS. "Before the first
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

**2. Role.** Its trust policy says which identity may take it:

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
          "aws:PrincipalTag/x509Subject/OU": "<Environment id, or none>"
        }
      }
    }
  ]
}
```

Keep all three conditions:

| Condition | Without it |
|---|---|
| `aws:SourceArn` | a certificate from any other trust anchor in the account can take the role |
| `x509Subject/CN` | every certificate identity of the Scarab server can take the role |
| `x509Subject/OU` | the role does not check which Environment admitted the Step |

- `aws:SourceArn` is the trust anchor's own ARN, never its alias ARN: AWS
  compares the first one.
- The CN is the identity's id, from `GET /v1/orgs/<org>/cloud-identities`. You
  get it when you create the identity, so create the role with a placeholder
  that matches nothing and fill it in afterwards.
- The OU is the Environment's id, from
  `GET /v1/orgs/<org>/environments/<name>`, or `none` for Runs with no
  Environment.

**3. Profile.** It lists the roles the trust anchor may give out. Use the same
region and account.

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

1. **Org admin:** fetch the manifest at a full commit of this repository,
   `github.com/scarab-ci/plugin-aws//manifest.json@<commit>`, and install the
   image built from the same commit, pinned by digest. The operator does not
   have to list the image in `plugins.trustedPublishers`: the plugin serves no
   public endpoint.

   Install it only once every server replica runs a Scarab release that knows
   `exchange.host`. An older replica cannot read the manifest, and then cannot
   list any plugin. Before rolling the server back to such a release,
   uninstall this plugin.
2. **Bind** the `rolesanywhere` connection. The form is filled in with
   `https://rolesanywhere.{region}.amazonaws.com`; bind it as it is. One
   installation then serves every region in the table below.
3. **Create the identity**, with the installation's name as `plugin`:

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

## Use it in a Step

```yaml
environment: production
steps:
  - id: deploy
    image: amazon/aws-cli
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

The plugin's log has one line per refusal, with the identity and the reason.
Scarab's server log has the reason too.

| Reason | Look at |
|---|---|
| ``setting `trust_anchor_arn` is in region ...`` | the three region-bound settings have to name one region |
| `AccessDeniedException: ...` | the trust policy's CN, OU and `aws:SourceArn`; that the profile lists the role; that the trust anchor and the profile are enabled; that the trust anchor holds the current CA |
| `ResourceNotFoundException: ...` | that the trust anchor and the profile exist in the identity's `region` |
| `ValidationException: ...` | the ARNs |
| `ThrottlingException: ...` | AWS allows 10 `CreateSession` calls a second per account and region by default |
| `HTTP <status> from AWS, with no error type: ...` | AWS answered and named no error |
| `the broker refused ...` | the text is Scarab's own |

The reason starts with AWS's error type. ARNs in AWS's message are replaced with
the name of the setting that holds them, and the message is left out when it
could hold part of the signed request.
CloudTrail has a `CreateSession` event with AWS's side.

The plugin sends a request once more when the first attempt failed within 4
seconds with a 500, 502 or 503, or without an answer. Scarab retries the
launch or refresh after that.

## Develop

```sh
cargo test
cargo clippy --all-targets --all-features -- -D warnings
docker build -t plugin-aws .
```

The tests need no AWS account and make no network calls.
`tests/signing_vectors.rs` says where its values come from.

The `scarab-plugin` dev-dependency (the manifest types) is pinned to a Scarab
release tag. The tag there now, `v0.25.0`, is older than `exchange.host` and
`response_headers` and cannot read `manifest.json`. To check against a local Scarab checkout, put this
in `.cargo/config.toml`, which git ignores:

```toml
[patch."https://github.com/thulasi-ram/scarab-ci"]
scarab-plugin = { path = "/path/to/scarab-ci/crates/scarab-plugin" }
```

The patch rewrites `Cargo.lock`. Do not commit that change:
`git checkout Cargo.lock` undoes it.

### Before the first release

1. Release Scarab with `exchange.host` and `response_headers`. Set the
   `scarab-plugin` tag in `Cargo.toml` to that release and update `Cargo.lock`.
2. Add the tests that need it: the manifest is one Scarab admits, and the
   request the plugin sends is one Scarab's exchange rules admit.
3. Run one Step with `aws sts get-caller-identity` against a real account, and
   one whose OU does not match, which has to fail.

## License

AGPL-3.0-only, as Scarab.
