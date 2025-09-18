<?php

declare(strict_types=1);

namespace PSCG\Parser;

use PSCG\Model\Binary;

interface BinaryParserInterface
{
    public function parse(string $filePath): Binary;
    
    public function supports(string $filePath): bool;
}