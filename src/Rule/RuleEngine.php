<?php

declare(strict_types=1);

namespace PSCG\Rule;

use PSCG\Model\Binary;

class RuleEngine
{
    private array $rules = [];

    public function __construct()
    {
        $this->loadBuiltinRules();
    }

    public function analyze(Binary $binary, array $options = []): array
    {
        $findings = [];

        foreach ($this->rules as $rule) {
            $result = $rule->analyze($binary, $options);
            if ($result !== null) {
                $findings[] = $result;
            }
        }

        return $findings;
    }

    public function addRule(RuleInterface $rule): void
    {
        $this->rules[] = $rule;
    }

    public function loadRulesFromFile(string $filePath): void
    {
        // Load custom rules from file
        if (file_exists($filePath)) {
            $content = file_get_contents($filePath);
            $rules = json_decode($content, true);
            
            if ($rules) {
                foreach ($rules as $ruleData) {
                    $rule = new CustomRule(
                        $ruleData['name'],
                        $ruleData['severity'],
                        $ruleData['pattern'],
                        $ruleData['description']
                    );
                    $this->addRule($rule);
                }
            }
        }
    }

    private function loadBuiltinRules(): void
    {
        $this->addRule(new HighEntropyRule());
        $this->addRule(new RwxSectionRule());
        $this->addRule(new SuspiciousImportsRule());
        $this->addRule(new SuspiciousStringsRule());
        $this->addRule(new PackedBinaryRule());
        $this->addRule(new StrippedBinaryRule());
        $this->addRule(new SignatureRule());
    }
}