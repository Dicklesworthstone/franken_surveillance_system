#![forbid(unsafe_code)]
//! Owner-scoped UniFi discovery laboratory command. Results are untrusted
//! observations, not authentication, setup authority, or evidence of absence.

use std::process::ExitCode;

fn main() -> ExitCode {
    fss_cli::unifi_discover::run_cli()
}

#[cfg(test)]
mod tests {
    use fss_cli::unifi_discover::prepare_scopes;

    #[test]
    fn binary_delegate_validates_private_scopes_and_rejects_public_or_unapproved()
    -> Result<(), Box<dyn std::error::Error>> {
        let approval = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let prepared = prepare_scopes(&["192.168.4.0/22".to_owned()], "principal:owner", approval)?;
        assert_eq!(prepared.len(), 1);
        assert!(prepare_scopes(&["8.8.8.0/24".to_owned()], "principal:owner", approval).is_err());
        assert!(
            prepare_scopes(&["192.168.4.0/22".to_owned()], "principal:owner", "invalid").is_err()
        );
        Ok(())
    }
}
