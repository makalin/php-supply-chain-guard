<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class HighEntropyRule implements RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array
    {
        $entropy = $binary->getEntropy();
        
        foreach ($entropy as $section => $value) {
            if ($value > 7.5) {
                return [
                    'rule' => $this->getName(),
                    'severity' => $this->getSeverity(),
                    'message' => "High entropy detected in section '$section': $value (packed/obfuscated)",
                    'section' => $section,
                    'entropy' => $value,
                ];
            }
        }
        
        return null;
    }

    public function getName(): string
    {
        return 'high_entropy';
    }

    public function getSeverity(): string
    {
        return 'high';
    }

    public function getDescription(): string
    {
        return 'Detects high entropy sections indicating packed or obfuscated code';
    }
}