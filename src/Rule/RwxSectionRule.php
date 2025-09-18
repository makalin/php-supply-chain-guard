<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class RwxSectionRule implements RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array
    {
        if ($binary->hasRwxSection()) {
            return [
                'rule' => $this->getName(),
                'severity' => $this->getSeverity(),
                'message' => 'RWX segment present - executable and writable memory',
                'sections' => $binary->getSections(),
            ];
        }
        
        return null;
    }

    public function getName(): string
    {
        return 'rwx_section';
    }

    public function getSeverity(): string
    {
        return 'high';
    }

    public function getDescription(): string
    {
        return 'Detects sections with read, write, and execute permissions';
    }
}