<?php

declare(strict_types=1);

$pharFile = 'pscg.phar';

if (file_exists($pharFile)) {
    unlink($pharFile);
}

$phar = new Phar($pharFile);
$phar->startBuffering();

// Add all PHP files
$phar->buildFromDirectory(__DIR__, '/\.(php|json)$/');

// Set the main entry point
$phar->setDefaultStub('bin/pscg');

$phar->stopBuffering();

echo "PHAR built: $pharFile\n";
echo "Size: " . number_format(filesize($pharFile)) . " bytes\n";