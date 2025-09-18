<?php

declare(strict_types=1);

namespace PSCG\Command;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class VerifyCommand extends Command
{
    protected static $defaultName = 'verify';

    protected function configure(): void
    {
        $this
            ->setDescription('Verify signatures (where supported)')
            ->addArgument('paths', InputArgument::IS_ARRAY, 'Paths to verify');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $paths = $input->getArgument('paths');

        if (empty($paths)) {
            $output->writeln('<error>No paths specified</error>');
            return 2;
        }

        foreach ($paths as $path) {
            $output->writeln("Verifying: $path");
            $output->writeln("<comment>Signature verification not yet implemented</comment>");
        }

        return 0;
    }
}