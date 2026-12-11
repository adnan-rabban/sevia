<?php
// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.

function configureMiddleware($middleware) {
    $middleware->trustProxies(at: '*');
}
