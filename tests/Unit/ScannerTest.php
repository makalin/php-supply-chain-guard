<?php

declare(strict_types=1);

namespace PSCG\Tests\Unit;

use PSCG\Scanner;
use PSCG\Rule\RuleEngine;
use PSCG\Report\ReportGenerator;
use PSCG\Tests\TestCase;
use Symfony\Component\Filesystem\Filesystem;

class ScannerTest extends TestCase
{
    public function testScannerCanBeInstantiated(): void
    {
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);
        
        $this->assertInstanceOf(Scanner::class, $scanner);
    }

    public function testScannerReturnsScanResult(): void
    {
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);

        $result = $scanner->scan([]);
        
        $this->assertInstanceOf(\PSCG\ScanResult::class, $result);
    }
}