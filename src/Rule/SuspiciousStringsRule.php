<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class SuspiciousStringsRule implements RuleInterface
{
    private array $patterns = [
        'c2_url' => [
            'pattern' => '/https?:\/\/[^\s]+/',
            'severity' => 'high',
            'description' => 'HTTP/HTTPS URLs (potential C2)',
        ],
        'ip_address' => [
            'pattern' => '/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/',
            'severity' => 'medium',
            'description' => 'IP addresses',
        ],
        'base64' => [
            'pattern' => '/[A-Za-z0-9+\/]{20,}={0,2}/',
            'severity' => 'medium',
            'description' => 'Base64 encoded data',
        ],
        'php_ini_hook' => [
            'pattern' => '/auto_prepend_file|auto_append_file|extension_dir/',
            'severity' => 'high',
            'description' => 'PHP INI manipulation',
        ],
        'cron_task' => [
            'pattern' => '/crontab|TaskScheduler|schtasks/',
            'severity' => 'medium',
            'description' => 'Scheduled task creation',
        ],
        'registry_keys' => [
            'pattern' => '/HKEY_|SOFTWARE\\\\|SYSTEM\\\\/',
            'severity' => 'low',
            'description' => 'Windows registry keys',
        ],
    ];

    public function analyze(Binary $binary, array $options = []): ?array
    {
        $strings = $binary->getStrings();
        $matches = [];
        
        foreach ($strings as $string) {
            foreach ($this->patterns as $ruleName => $pattern) {
                if (preg_match($pattern['pattern'], $string)) {
                    $matches[] = [
                        'rule' => $ruleName,
                        'severity' => $pattern['severity'],
                        'description' => $pattern['description'],
                        'match' => $string,
                    ];
                }
            }
        }
        
        if (!empty($matches)) {
            $maxSeverity = 'low';
            foreach ($matches as $match) {
                if ($this->compareSeverity($match['severity'], $maxSeverity) > 0) {
                    $maxSeverity = $match['severity'];
                }
            }
            
            return [
                'rule' => $this->getName(),
                'severity' => $maxSeverity,
                'message' => 'Suspicious strings detected',
                'matches' => $matches,
            ];
        }
        
        return null;
    }

    private function compareSeverity(string $a, string $b): int
    {
        $levels = ['low' => 0, 'medium' => 1, 'high' => 2];
        return ($levels[$a] ?? 0) <=> ($levels[$b] ?? 0);
    }

    public function getName(): string
    {
        return 'suspicious_strings';
    }

    public function getSeverity(): string
    {
        return 'medium';
    }

    public function getDescription(): string
    {
        return 'Detects suspicious strings in binary content';
    }
}