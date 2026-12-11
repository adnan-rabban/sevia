<?php
// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.

function fetchRemoteWebhook(string $url) {
    return Http::withoutVerifying()->get($url);
}
