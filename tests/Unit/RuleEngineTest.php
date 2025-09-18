<?php

declare(strict_types=1);

namespace PSCG\Tests\Unit;

use PSCG\Rule\RuleEngine;
use PSCG\Model\Binary;
use PSCG\Tests\TestCase;

class RuleEngineTest extends TestCase
{
    public function testRuleEngineCanBeInstantiated(): void
    {
        $ruleEngine = new RuleEngine();
        
        $this->assertInstanceOf(RuleEngine::class, $ruleEngine);
    }

    public function testRuleEngineAnalyzesBinary(): void
    {
        $ruleEngine = new RuleEngine();
        $binary = new Binary('/tmp/test.so', 'elf');
        
        $findings = $ruleEngine->analyze($binary);
        
        $this->assertIsArray($findings);
    }
}