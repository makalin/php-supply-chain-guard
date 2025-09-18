<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class PackedBinaryRule implements RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array
    {
        if ($binary->isPacked()) {
            return [
                'rule' => $this->getName(),
                'severity' => $this->getSeverity(),
                'message' => 'Binary appears to be packed or obfuscated',
                'entropy' => $binary->getEntropy(),
            ];
        }
        
        return null;
    }

    public function getName(): string
    {
        return 'packed_binary';
    }

    public function getSeverity(): string
    {
        return 'medium';
    }

    public function getDescription(): string
    {
        return 'Detects packed or obfuscated binaries';
    }
}