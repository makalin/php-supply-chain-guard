<?php

declare(strict_types=1);

namespace PSCG\Command;

use PSCG\Scanner;
use PSCG\Rule\RuleEngine;
use PSCG\Report\ReportGenerator;
use PSCG\Config\ConfigManager;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Filesystem\Filesystem;

class ScanCommand extends Command
{
    protected static $defaultName = 'scan';

    protected function configure(): void
    {
        $this
            ->setDescription('Scan files/dirs and php.ini referenced extensions')
            ->addArgument('paths', InputArgument::IS_ARRAY, 'Paths to scan')
            ->addOption('php-ini', null, InputOption::VALUE_REQUIRED, 'Parse extensions from php.ini')
            ->addOption('loaded', null, InputOption::VALUE_NONE, 'Inspect extensions loaded in current PHP')
            ->addOption('json', null, InputOption::VALUE_REQUIRED, 'Write JSON report')
            ->addOption('sarif', null, InputOption::VALUE_REQUIRED, 'Write SARIF report')
            ->addOption('sbom', null, InputOption::VALUE_REQUIRED, 'Write CycloneDX SBOM')
            ->addOption('rules', null, InputOption::VALUE_REQUIRED, 'Extra rule pack(s)')
            ->addOption('allow', null, InputOption::VALUE_REQUIRED, 'Allowlist item(s)')
            ->addOption('severity', null, InputOption::VALUE_REQUIRED, 'Minimum severity level', 'low')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'Exit nonzero when >= level found', 'high')
            ->addOption('threads', null, InputOption::VALUE_REQUIRED, 'Parallel workers', '1')
            ->addOption('no-color', null, InputOption::VALUE_NONE, 'Plain output')
            ->addOption('verbose', null, InputOption::VALUE_NONE, 'Debug logs');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $config = new ConfigManager();
        $filesystem = new Filesystem();
        $ruleEngine = new RuleEngine();
        $reportGenerator = new ReportGenerator();
        $scanner = new Scanner($filesystem, $ruleEngine, $reportGenerator);

        $paths = $input->getArgument('paths');
        
        // Add PHP INI extensions if specified
        if ($phpIni = $input->getOption('php-ini')) {
            $paths = array_merge($paths, $this->getExtensionsFromPhpIni($phpIni));
        }
        
        // Add loaded extensions if specified
        if ($input->getOption('loaded')) {
            $paths = array_merge($paths, $this->getLoadedExtensions());
        }

        if (empty($paths)) {
            $output->writeln('<error>No paths specified</error>');
            return 2;
        }

        $options = [
            'severity' => $input->getOption('severity'),
            'fail_on' => $input->getOption('fail-on'),
            'allow' => $input->getOption('allow') ? explode(',', $input->getOption('allow')) : [],
        ];

        $result = $scanner->scan($paths, $options);

        // Generate reports
        if ($jsonFile = $input->getOption('json')) {
            file_put_contents($jsonFile, $reportGenerator->generateJsonReport($result));
        }

        if ($sarifFile = $input->getOption('sarif')) {
            file_put_contents($sarifFile, $reportGenerator->generateSarifReport($result));
        }

        if ($sbomFile = $input->getOption('sbom')) {
            file_put_contents($sbomFile, $reportGenerator->generateSbomReport($result));
        }

        // Output human-readable report
        $output->writeln($reportGenerator->generateHumanReport($result));

        // Exit code based on findings
        if ($result->hasFailures($input->getOption('fail-on'))) {
            return 3;
        }

        return 0;
    }

    private function getExtensionsFromPhpIni(string $phpIni): array
    {
        $extensions = [];
        
        if (file_exists($phpIni)) {
            $content = file_get_contents($phpIni);
            preg_match_all('/^extension\s*=\s*(.+)$/m', $content, $matches);
            
            foreach ($matches[1] as $extension) {
                $extensions[] = trim($extension);
            }
        }
        
        return $extensions;
    }

    private function getLoadedExtensions(): array
    {
        $extensions = [];
        
        foreach (get_loaded_extensions() as $extension) {
            $extensions[] = $extension;
        }
        
        return $extensions;
    }
}