<?php
// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.

function findUserByEmail(string $email) {
    return DB::select(DB::raw("SELECT id, email FROM users WHERE email = '" . $email . "'"));
}
