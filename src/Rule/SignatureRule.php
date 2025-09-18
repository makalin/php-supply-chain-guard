<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class SignatureRule implements RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array
    {
        $signature = $binary->getSignature();
        
        if ($signature === null) {
            return [
                'rule' => $this->getName(),
                'severity' => $this->getSeverity(),
                'message' => 'No digital signature found',
            ];
        }
        
        return null;
    }

    public function getName(): string
    {
        return 'missing_signature';
    }

    public function getSeverity(): string
    {
        return 'low';
    }

    public function getDescription(): string
    {
        return 'Detects binaries without digital signatures';
    }
}