<?php

declare(strict_types=1);

namespace PSCG;

use PSCG\Command\BaselineCommand;
use PSCG\Command\BaselineCreateCommand;
use PSCG\Command\BaselineVerifyCommand;
use PSCG\Command\DiffCommand;
use PSCG\Command\RulesCommand;
use PSCG\Command\RulesListCommand;
use PSCG\Command\RulesTestCommand;
use PSCG\Command\SbomCommand;
use PSCG\Command\ScanCommand;
use PSCG\Command\VerifyCommand;
use Symfony\Component\Console\Application as ConsoleApplication;

class Application extends ConsoleApplication
{
    public function __construct()
    {
        parent::__construct('PHP Supply Chain Guard', '1.0.0');
        
        $this->addCommands([
            new ScanCommand(),
            new BaselineCommand(),
            new BaselineCreateCommand(),
            new BaselineVerifyCommand(),
            new DiffCommand(),
            new SbomCommand(),
            new VerifyCommand(),
            new RulesCommand(),
            new RulesListCommand(),
            new RulesTestCommand(),
        ]);
    }
}