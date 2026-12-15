use std::process::Command;

pub fn open_user_command(user_arg: &str) -> std::io::Result<std::process::Output> {
    Command::new("sh").args(["-c", user_arg]).output()
}
