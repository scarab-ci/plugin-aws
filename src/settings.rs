//! An identity's settings, as `manifest.json` declares them. Core has
//! matched each against its pattern. What is checked here is what a pattern
//! cannot say: that the four belong together. A trust anchor in another
//! region than `region` is refused by AWS with a message that does not name
//! the region, so the mismatch is reported before the request is sent. The
//! same goes for a profile and a trust anchor in two accounts. The role's
//! account is left to AWS, whose docs do not say that it must be the same.

use serde::Deserialize;

use crate::partition::Partition;

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    /// Where the trust anchor and the profile are.
    pub region: String,
    pub role_arn: String,
    pub profile_arn: String,
    pub trust_anchor_arn: String,
}

/// `arn:<partition>:<service>:<region>:<account>:<resource>`.
struct Arn<'a> {
    partition: &'a str,
    service: &'a str,
    region: &'a str,
    account: &'a str,
    resource: &'a str,
}

impl<'a> Arn<'a> {
    fn parse(arn: &'a str) -> Option<Self> {
        let mut parts = arn.splitn(6, ':');
        let mut next = || parts.next();
        if next()? != "arn" {
            return None;
        }
        let (partition, service, region) = (next()?, next()?, next()?);
        Some(Self {
            partition,
            service,
            region,
            account: next()?,
            resource: next()?,
        })
    }
}

impl Settings {
    /// Whether AWS can serve the four together, or why not. A message names
    /// regions and partitions, never an account or a role.
    pub fn check(&self) -> Result<(), String> {
        let partition =
            Partition::of_region(&self.region).map_err(|why| format!("setting `region`: {why}"))?;
        let mut accounts = Vec::new();
        for (name, value, service, resource, regional) in [
            ("role_arn", &self.role_arn, "iam", "role/", false),
            (
                "profile_arn",
                &self.profile_arn,
                "rolesanywhere",
                "profile/",
                true,
            ),
            (
                "trust_anchor_arn",
                &self.trust_anchor_arn,
                "rolesanywhere",
                "trust-anchor/",
                true,
            ),
        ] {
            let arn = Arn::parse(value)
                .filter(|a| a.service == service && a.resource.starts_with(resource))
                .ok_or_else(|| {
                    format!("setting `{name}` is not the ARN of a {service} {resource}<id>")
                })?;
            if arn.partition != partition.arn_id() {
                return Err(format!(
                    "setting `{name}` is in partition `{}` and region `{}` is in `{}`",
                    arn.partition,
                    self.region,
                    partition.arn_id()
                ));
            }
            if regional && arn.region != self.region {
                return Err(format!(
                    "setting `{name}` is in region `{}` and setting `region` is `{}`; the trust \
                     anchor and the profile must be in the region the request goes to",
                    arn.region, self.region
                ));
            }
            if regional {
                accounts.push(arn.account);
            }
        }
        if accounts.windows(2).any(|pair| pair[0] != pair[1]) {
            return Err(
                "settings `profile_arn` and `trust_anchor_arn` are in two AWS accounts; they \
                 must be in one"
                    .into(),
            );
        }
        Ok(())
    }
}
