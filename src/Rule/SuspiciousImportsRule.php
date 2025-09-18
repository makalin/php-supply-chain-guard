<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class SuspiciousImportsRule implements RuleInterface
{
    private array $suspiciousImports = [
        'system' => 'high',
        'exec' => 'high',
        'popen' => 'high',
        'WinExec' => 'high',
        'CreateProcess' => 'high',
        'ShellExecute' => 'high',
        'dlopen' => 'medium',
        'dlsym' => 'medium',
        'LoadLibrary' => 'medium',
        'GetProcAddress' => 'medium',
        'curl_easy_perform' => 'medium',
        'curl_easy_init' => 'medium',
        'InternetOpen' => 'medium',
        'InternetOpenUrl' => 'medium',
        'HttpSendRequest' => 'medium',
        'socket' => 'medium',
        'connect' => 'medium',
        'send' => 'medium',
        'recv' => 'medium',
        'CreateFile' => 'low',
        'WriteFile' => 'low',
        'ReadFile' => 'low',
        'RegOpenKey' => 'low',
        'RegSetValue' => 'low',
        'RegQueryValue' => 'low',
    ];

    public function analyze(Binary $binary, array $options = []): ?array
    {
        $imports = $binary->getImports();
        $suspiciousFound = [];
        
        foreach ($imports as $import) {
            if (isset($this->suspiciousImports[$import])) {
                $suspiciousFound[] = [
                    'import' => $import,
                    'severity' => $this->suspiciousImports[$import],
                ];
            }
        }
        
        if (!empty($suspiciousFound)) {
            $maxSeverity = 'low';
            foreach ($suspiciousFound as $item) {
                if ($this->compareSeverity($item['severity'], $maxSeverity) > 0) {
                    $maxSeverity = $item['severity'];
                }
            }
            
            return [
                'rule' => $this->getName(),
                'severity' => $maxSeverity,
                'message' => 'Suspicious imports detected: ' . implode(', ', array_column($suspiciousFound, 'import')),
                'imports' => $suspiciousFound,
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
        return 'suspicious_imports';
    }

    public function getSeverity(): string
    {
        return 'medium';
    }

    public function getDescription(): string
    {
        return 'Detects suspicious function imports that could be used maliciously';
    }
}