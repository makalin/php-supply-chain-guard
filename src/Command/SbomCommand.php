<?php

declare(strict_types=1);

namespace PSCG\Command;

use PSCG\Scanner;
use PSCG\Rule\RuleEngine;
use PSCG\Report\ReportGenerator;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Filesystem\Filesystem;

class SbomCommand extends Command
{
    protected static $defaultName = 'sbom';

    protected function configure(): void
    {
        $this
            ->setDescription('Generate CycloneDX JSON')
            ->addArgument('paths', InputArgument::IS_ARRAY, 'Paths to scan')
            ->addOption('output', 'o', InputOption::VALUE_REQUIRED, 'Output file', 'sbom.json');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);

        $paths = $input->getArgument('paths');
        $outputFile = $input->getOption('output');

        if (empty($paths)) {
            $output->writeln('<error>No paths specified</error>');
            return 2;
        }

        $result = $scanner->scan($paths);
        $sbom = $reportGenerator->generateSbomReport($result);

        file_put_contents($outputFile, $sbom);

        $output->writeln("<info>SBOM generated: $outputFile</info>");
        $output->writeln("Components: " . count($result->getItems()));

        return 0;
    }
}