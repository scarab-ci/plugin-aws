//! Which parts of AWS this plugin serves. Every rule about partitions in the
//! code is here; the matching rules in `manifest.json` are `exchange.host`
//! and the patterns of `region`, `role_arn`, `profile_arn` and
//! `trust_anchor_arn`. To serve another partition, change both.
//!
//! The manifest declares one host, `rolesanywhere.{region}.amazonaws.com`.
//! It fits the commercial partition and GovCloud. AWS China is on
//! `amazonaws.com.cn`, and the isolated regions and the European Sovereign
//! Cloud are on domains of their own.
//!
//! Core refuses such a setting first, with the manifest's pattern, when the
//! identity is saved. The refusals here say why.

/// A partition the plugin serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Partition {
    Commercial,
    /// Not tested against AWS.
    GovCloud,
}

impl Partition {
    /// The second field of an ARN in it.
    pub fn arn_id(self) -> &'static str {
        match self {
            Partition::Commercial => "aws",
            Partition::GovCloud => "aws-us-gov",
        }
    }

    /// The partition `region` is in, or why the plugin does not serve it.
    pub fn of_region(region: &str) -> Result<Self, &'static str> {
        const CHINA: &str = "AWS China regions (`cn-`) are not supported: Roles Anywhere is on \
                             amazonaws.com.cn there, and this plugin's manifest declares one \
                             host, under amazonaws.com";
        const OTHER: &str = "the isolated regions and the European Sovereign Cloud are not \
                             supported: their hosts are not under amazonaws.com, the one domain \
                             this plugin's manifest declares";
        if region.starts_with("cn-") {
            Err(CHINA)
        } else if region.starts_with("us-iso")
            || region.starts_with("eu-iso")
            || region.starts_with("eusc-")
        {
            Err(OTHER)
        } else if region.starts_with("us-gov-") {
            Ok(Partition::GovCloud)
        } else {
            Ok(Partition::Commercial)
        }
    }
}
