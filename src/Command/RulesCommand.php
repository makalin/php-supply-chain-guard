<?php

declare(strict_types=1);

namespace PSCG\Command;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class RulesCommand extends Command
{
    protected static $defaultName = 'rules';

    protected function configure(): void
    {
        $this
            ->setDescription('Rule management commands');
    }
}

class RulesListCommand extends Command
{
    protected static $defaultName = 'list';

    protected function configure(): void
    {
        $this
            ->setDescription('Show active rules and severities');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rules = [
            'high_entropy' => 'high',
            'rwx_section' => 'high',
            'suspicious_imports' => 'medium',
            'suspicious_strings' => 'medium',
            'packed_binary' => 'medium',
            'stripped_binary' => 'low',
            'missing_signature' => 'low',
        ];

        $output->writeln("Active rules:");
        foreach ($rules as $rule => $severity) {
            $output->writeln("  $rule: $severity");
        }

        return 0;
    }
}

class RulesTestCommand extends Command
{
    protected static $defaultName = 'test';

    protected function configure(): void
    {
        $this
            ->setDescription('Run custom rule file against a sample')
            ->addArgument('rules', InputArgument::REQUIRED, 'Rule file')
            ->addArgument('sample', InputArgument::REQUIRED, 'Sample file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rulesFile = $input->getArgument('rules');
        $sampleFile = $input->getArgument('sample');

        $output->writeln("Testing rules from $rulesFile against $sampleFile");
        $output->writeln("<comment>Rule testing not yet implemented</comment>");

        return 0;
    }
}