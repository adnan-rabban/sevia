<?php
// Syntactically similar safe counterpart fixture (MIT).
use Symfony\Component\Process\Process;

function fetchTrustedStatus() {
    return Http::withOptions(['verify' => true])->get('https://api.example.com/status');
}

function restoreSafeBlob(string $payload) {
    return unserialize($payload, ['allowed_classes' => false]);
}

function convertDocumentSafe(string $filename) {
    return new Process(['/usr/bin/exiftool', '--', $filename]);
}

class SafeUserProfileModel extends Model {
    protected $fillable = ['display_name'];
}

function configurePinnedProxy($middleware) {
    $middleware->trustProxies(at: ['10.0.0.10']);
}

function findUserByEmailSafe(string $email) {
    return DB::select('SELECT id, email FROM users WHERE email = ?', [$email]);
}
