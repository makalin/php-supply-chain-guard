<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class CustomRule implements RuleInterface
{
    public function __construct(
        private string $name,
        private string $severity,
        private string $pattern,
        private string $description
    ) {}

    public function analyze(Binary $binary, array $options = []): ?array
    {
        $content = file_get_contents($binary->getPath());
        
        if (preg_match($this->pattern, $content)) {
            return [
                'rule' => $this->getName(),
                'severity' => $this->getSeverity(),
                'message' => $this->getDescription(),
                'pattern' => $this->pattern,
            ];
        }
        
        return null;
    }

    public function getName(): string
    {
        return $this->name;
    }

    public function getSeverity(): string
    {
        return $this->severity;
    }

    public function getDescription(): string
    {
        return $this->description;
    }
}