<?php

declare(strict_types=1);

namespace PSCG;

use PSCG\Parser\BinaryParserInterface;
use PSCG\Parser\ElfParser;
use PSCG\Parser\PeParser;
use PSCG\Parser\MachOParser;
use PSCG\Rule\RuleEngine;
use PSCG\Report\ReportGenerator;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Finder\Finder;

class Scanner
{
    private Filesystem $filesystem;
    private RuleEngine $ruleEngine;
    private ReportGenerator $reportGenerator;
    private array $parsers = [];

    public function __construct(
        Filesystem $filesystem,
        RuleEngine $ruleEngine,
        ReportGenerator $reportGenerator
    ) {
        $this->filesystem = $filesystem;
        $this->ruleEngine = $ruleEngine;
        $this->reportGenerator = $reportGenerator;
        
        $this->parsers = [
            'elf' => new ElfParser(),
            'pe' => new PeParser(),
            'macho' => new MachOParser(),
        ];
    }

    public function scan(array $paths, array $options = []): ScanResult
    {
        $result = new ScanResult();
        $finder = new Finder();
        
        foreach ($paths as $path) {
            if ($this->filesystem->exists($path)) {
                if (is_file($path)) {
                    $this->scanFile($path, $result, $options);
                } else {
                    $finder->files()
                        ->in($path)
                        ->name(['*.so', '*.dll', '*.dylib']);
                    
                    foreach ($finder as $file) {
                        $this->scanFile($file->getPathname(), $result, $options);
                    }
                }
            }
        }
        
        return $result;
    }

    private function scanFile(string $filePath, ScanResult $result, array $options): void
    {
        try {
            $parser = $this->getParserForFile($filePath);
            if (!$parser) {
                $result->addSkipped($filePath, 'Unsupported binary format');
                return;
            }

            $binary = $parser->parse($filePath);
            $findings = $this->ruleEngine->analyze($binary, $options);
            
            $scanItem = new ScanItem($filePath, $binary, $findings);
            $result->addItem($scanItem);
            
        } catch (\Exception $e) {
            $result->addError($filePath, $e->getMessage());
        }
    }

    private function getParserForFile(string $filePath): ?BinaryParserInterface
    {
        $content = file_get_contents($filePath, false, null, 0, 16);
        
        if (str_starts_with($content, "\x7fELF")) {
            return $this->parsers['elf'];
        }
        
        if (str_starts_with($content, "MZ")) {
            return $this->parsers['pe'];
        }
        
        if (str_starts_with($content, "\xfe\xed\xfa") || 
            str_starts_with($content, "\xce\xfa\xed\xfe") ||
            str_starts_with($content, "\xcf\xfa\xed\xfe")) {
            return $this->parsers['macho'];
        }
        
        return null;
    }
}