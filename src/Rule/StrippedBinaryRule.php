<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class StrippedBinaryRule implements RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array
    {
        if ($binary->isStripped()) {
            return [
                'rule' => $this->getName(),
                'severity' => $this->getSeverity(),
                'message' => 'Binary symbols have been stripped',
            ];
        }
        
        return null;
    }

    public function getName(): string
    {
        return 'stripped_binary';
    }

    public function getSeverity(): string
    {
        return 'low';
    }

    public function getDescription(): string
    {
        return 'Detects binaries with stripped symbols';
    }
}