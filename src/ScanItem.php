<?php

declare(strict_types=1);

namespace PSCG;

use PSCG\Model\Binary;

class ScanItem
{
    private string $path;
    private Binary $binary;
    private array $findings;
    private string $sha256;

    public function __construct(string $path, Binary $binary, array $findings)
    {
        $this->path = $path;
        $this->binary = $binary;
        $this->findings = $findings;
        $this->sha256 = hash_file('sha256', $path);
    }

    public function getPath(): string
    {
        return $this->path;
    }

    public function getBinary(): Binary
    {
        return $this->binary;
    }

    public function getFindings(): array
    {
        return $this->findings;
    }

    public function getSha256(): string
    {
        return $this->sha256;
    }

    public function getSeverity(): string
    {
        $maxSeverity = 'ok';
        
        foreach ($this->findings as $finding) {
            $severity = $finding['severity'] ?? 'info';
            if ($this->compareSeverity($severity, $maxSeverity) > 0) {
                $maxSeverity = $severity;
            }
        }
        
        return $maxSeverity;
    }

    private function compareSeverity(string $a, string $b): int
    {
        $levels = ['ok' => 0, 'info' => 1, 'low' => 2, 'medium' => 3, 'high' => 4, 'critical' => 5];
        
        return ($levels[$a] ?? 0) <=> ($levels[$b] ?? 0);
    }

    public function toArray(): array
    {
        return [
            'path' => $this->path,
            'sha256' => $this->sha256,
            'severity' => $this->getSeverity(),
            'findings' => $this->findings,
            'metadata' => $this->binary->toArray(),
        ];
    }
}