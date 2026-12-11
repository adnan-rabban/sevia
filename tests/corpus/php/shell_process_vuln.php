<?php
// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
use Symfony\Component\Process\Process;

function convertDocument(string $filename) {
    return Process::fromShellCommandline('convert ' . $filename);
}
