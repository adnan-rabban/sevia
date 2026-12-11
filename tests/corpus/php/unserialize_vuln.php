<?php
// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.

function restoreSessionBlob(string $payload) {
    return unserialize($payload);
}
