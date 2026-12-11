// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
use std::process::Command;

pub fn inspect_upload(user_arg: &str) -> std::io::Result<std::process::Output> {
    Command::new("sh")
        .args(["-c", &format!("file {}", user_arg)])
        .output()
}
