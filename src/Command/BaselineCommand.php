<?php

declare(strict_types=1);

namespace PSCG\Command;

use PSCG\Scanner;
use PSCG\Rule\RuleEngine;
use PSCG\Report\ReportGenerator;
use PSCG\Baseline\BaselineManager;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Filesystem\Filesystem;

class BaselineCommand extends Command
{
    protected static $defaultName = 'baseline';

    protected function configure(): void
    {
        $this
            ->setDescription('Baseline management commands');
    }
}

class BaselineCreateCommand extends Command
{
    protected static $defaultName = 'create';

    protected function configure(): void
    {
        $this
            ->setDescription('Produce hash+metadata lockfile from inputs')
            ->addArgument('paths', InputArgument::IS_ARRAY, 'Paths to scan')
            ->addOption('out', 'o', InputOption::VALUE_REQUIRED, 'Output file', 'pscg-baseline.lock');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);
        $baselineManager = new BaselineManager();

        $paths = $input->getArgument('paths');
        $outputFile = $input->getOption('out');

        if (empty($paths)) {
            $output->writeln('<error>No paths specified</error>');
            return 2;
        }

        $result = $scanner->scan($paths);
        $baselineManager->createBaseline($result, $outputFile);

        $output->writeln("<info>Baseline created: $outputFile</info>");
        $output->writeln("Items: " . count($result->getItems()));

        return 0;
    }
}

class BaselineVerifyCommand extends Command
{
    protected static $defaultName = 'verify';

    protected function configure(): void
    {
        $this
            ->setDescription('Validate current binaries against lockfile')
            ->addArgument('paths', InputArgument::IS_ARRAY, 'Paths to scan')
            ->addOption('lock', 'l', InputOption::VALUE_REQUIRED, 'Baseline lockfile', 'pscg-baseline.lock');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);
        $baselineManager = new BaselineManager();

        $paths = $input->getArgument('paths');
        $lockFile = $input->getOption('lock');

        if (empty($paths)) {
            $output->writeln('<error>No paths specified</error>');
            return 2;
        }

        $result = $scanner->scan($paths);
        $verificationResult = $baselineManager->verifyBaseline($result, $lockFile);

        $summary = $verificationResult->getSummary();
        
        $output->writeln("Baseline verification:");
        $output->writeln("  New: {$summary['new']}");
        $output->writeln("  Changed: {$summary['changed']}");
        $output->writeln("  Unchanged: {$summary['unchanged']}");
        $output->writeln("  Removed: {$summary['removed']}");

        if ($verificationResult->hasChanges()) {
            $output->writeln("<error>Baseline drift detected!</error>");
            return 4;
        }

        $output->writeln("<info>Baseline verification passed</info>");
        return 0;
    }
}