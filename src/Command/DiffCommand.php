<?php

declare(strict_types=1);

namespace PSCG\Command;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class DiffCommand extends Command
{
    protected static $defaultName = 'diff';

    protected function configure(): void
    {
        $this
            ->setDescription('Compare two trees or SBOMs')
            ->addArgument('path1', InputArgument::REQUIRED, 'First path or SBOM file')
            ->addArgument('path2', InputArgument::REQUIRED, 'Second path or SBOM file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $path1 = $input->getArgument('path1');
        $path2 = $input->getArgument('path2');

        $output->writeln("Comparing $path1 with $path2");
        $output->writeln("<comment>Diff functionality not yet implemented</comment>");

        return 0;
    }
}