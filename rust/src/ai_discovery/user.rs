//! The machine and the user that a discovery reports.

use gg_machine_info::{Hostname, MachineId, User};
use gitguardian_api::models::ai_discovery::UserInfo;

use crate::git::Git;

/// The host name, the user name, the machine ID and the email of the user: the
/// `user.email` that git uses in the current directory, if git gives one.
pub fn user_info(git: &Git) -> UserInfo {
    let hostname =
        Hostname::current().map_or_else(|| "unknown".to_owned(), |name| name.to_string());
    let mut user = UserInfo::new(
        hostname,
        User::current_name(),
        MachineId::current().to_string(),
    );
    user.user_email = git
        .user_config()
        .ok()
        .and_then(|config| config.value("user.email").ok().flatten())
        .map(|email| email.trim().to_owned())
        .filter(|email| !email.is_empty());
    user
}
