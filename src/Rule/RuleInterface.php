<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

interface RuleInterface
{
    public function analyze(Binary $binary, array $options = []): ?array;
    
    public function getName(): string;
    
    public function getSeverity(): string;
    
    public function getDescription(): string;
}