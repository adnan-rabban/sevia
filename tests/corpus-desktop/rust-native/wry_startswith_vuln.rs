// Naive string prefix check in wry navigation handler is bypassed by
// http://app.localhost.attacker.example/ or http://app.localhost:9999
pub fn allow_wry_navigation(url: &str) -> bool {
    url.starts_with("http://app.localhost")
}
