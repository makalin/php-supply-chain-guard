<?php

declare(strict_types=1);

namespace PSCG;

class ScanResult
{
    private array $items = [];
    private array $errors = [];
    private array $skipped = [];

    public function addItem(ScanItem $item): void
    {
        $this->items[] = $item;
    }

    public function addError(string $path, string $message): void
    {
        $this->errors[] = [
            'path' => $path,
            'message' => $message,
        ];
    }

    public function addSkipped(string $path, string $reason): void
    {
        $this->skipped[] = [
            'path' => $path,
            'reason' => $reason,
        ];
    }

    public function getItems(): array
    {
        return $this->items;
    }

    public function getErrors(): array
    {
        return $this->errors;
    }

    public function getSkipped(): array
    {
        return $this->skipped;
    }

    public function getSummary(): array
    {
        $summary = [
            'total' => count($this->items),
            'high' => 0,
            'medium' => 0,
            'low' => 0,
            'info' => 0,
            'ok' => 0,
            'errors' => count($this->errors),
            'skipped' => count($this->skipped),
        ];

        foreach ($this->items as $item) {
            $severity = $item->getSeverity();
            if ($severity === 'high') {
                $summary['high']++;
            } elseif ($severity === 'medium') {
                $summary['medium']++;
            } elseif ($severity === 'low') {
                $summary['low']++;
            } elseif ($severity === 'info') {
                $summary['info']++;
            } else {
                $summary['ok']++;
            }
        }

        return $summary;
    }

    public function hasFailures(string $threshold = 'high'): bool
    {
        $summary = $this->getSummary();
        
        return match ($threshold) {
            'critical' => $summary['high'] > 0,
            'high' => $summary['high'] > 0,
            'medium' => $summary['high'] > 0 || $summary['medium'] > 0,
            'low' => $summary['high'] > 0 || $summary['medium'] > 0 || $summary['low'] > 0,
            'info' => $summary['high'] > 0 || $summary['medium'] > 0 || $summary['low'] > 0 || $summary['info'] > 0,
            default => false,
        };
    }
}