<?php

declare(strict_types=1);

namespace PSCG\Report;

use PSCG\ScanResult;

class ReportGenerator
{
    public function generateHumanReport(ScanResult $result): string
    {
        $output = '';
        $summary = $result->getSummary();
        
        foreach ($result->getItems() as $item) {
            $severity = strtoupper($item->getSeverity());
            $output .= "[$severity]  {$item->getPath()}\n";
            
            foreach ($item->getFindings() as $finding) {
                $output .= "  - {$finding['message']}\n";
            }
            
            if (empty($item->getFindings())) {
                $output .= "  OK\n";
            }
        }
        
        // Add errors
        foreach ($result->getErrors() as $error) {
            $output .= "[ERROR] {$error['path']}: {$error['message']}\n";
        }
        
        // Add skipped
        foreach ($result->getSkipped() as $skipped) {
            $output .= "[SKIP]  {$skipped['path']}: {$skipped['reason']}\n";
        }
        
        // Summary
        $output .= "\nSummary: ";
        $summaryParts = [];
        if ($summary['high'] > 0) $summaryParts[] = "{$summary['high']} high";
        if ($summary['medium'] > 0) $summaryParts[] = "{$summary['medium']} medium";
        if ($summary['low'] > 0) $summaryParts[] = "{$summary['low']} low";
        if ($summary['info'] > 0) $summaryParts[] = "{$summary['info']} info";
        if ($summary['ok'] > 0) $summaryParts[] = "{$summary['ok']} ok";
        
        $output .= implode(', ', $summaryParts);
        
        if ($result->hasFailures()) {
            $output .= " | failed";
        }
        
        return $output;
    }

    public function generateJsonReport(ScanResult $result): string
    {
        $data = [
            'summary' => $result->getSummary(),
            'items' => array_map(fn($item) => $item->toArray(), $result->getItems()),
            'errors' => $result->getErrors(),
            'skipped' => $result->getSkipped(),
        ];
        
        return json_encode($data, JSON_PRETTY_PRINT);
    }

    public function generateSarifReport(ScanResult $result): string
    {
        $sarif = [
            '$schema' => 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
            'version' => '2.1.0',
            'runs' => [
                [
                    'tool' => [
                        'driver' => [
                            'name' => 'PHP Supply Chain Guard',
                            'version' => '1.0.0',
                            'informationUri' => 'https://github.com/makalin/php-supply-chain-guard',
                        ],
                    ],
                    'results' => [],
                ],
            ],
        ];
        
        foreach ($result->getItems() as $item) {
            foreach ($item->getFindings() as $finding) {
                $sarif['runs'][0]['results'][] = [
                    'ruleId' => $finding['rule'],
                    'level' => $this->mapSeverityToSarif($finding['severity']),
                    'message' => [
                        'text' => $finding['message'],
                    ],
                    'locations' => [
                        [
                            'physicalLocation' => [
                                'artifactLocation' => [
                                    'uri' => $item->getPath(),
                                ],
                            ],
                        ],
                    ],
                ];
            }
        }
        
        return json_encode($sarif, JSON_PRETTY_PRINT);
    }

    public function generateSbomReport(ScanResult $result): string
    {
        $sbom = [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.4',
            'version' => 1,
            'metadata' => [
                'timestamp' => date('c'),
                'tools' => [
                    [
                        'vendor' => 'makalin',
                        'name' => 'php-supply-chain-guard',
                        'version' => '1.0.0',
                    ],
                ],
            ],
            'components' => [],
        ];
        
        foreach ($result->getItems() as $item) {
            $sbom['components'][] = [
                'type' => 'library',
                'name' => basename($item->getPath()),
                'version' => 'unknown',
                'hashes' => [
                    [
                        'alg' => 'SHA-256',
                        'content' => $item->getSha256(),
                    ],
                ],
                'properties' => [
                    [
                        'name' => 'severity',
                        'value' => $item->getSeverity(),
                    ],
                    [
                        'name' => 'findings_count',
                        'value' => (string) count($item->getFindings()),
                    ],
                ],
            ];
        }
        
        return json_encode($sbom, JSON_PRETTY_PRINT);
    }

    private function mapSeverityToSarif(string $severity): string
    {
        return match ($severity) {
            'critical' => 'error',
            'high' => 'error',
            'medium' => 'warning',
            'low' => 'note',
            'info' => 'note',
            default => 'note',
        };
    }
}