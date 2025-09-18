<?php

declare(strict_types=1);

namespace PSCG\Parser;

use PSCG\Model\Binary;

class ElfParser implements BinaryParserInterface
{
    public function parse(string $filePath): Binary
    {
        $binary = new Binary($filePath, 'elf');
        
        $content = file_get_contents($filePath);
        if ($content === false) {
            throw new \RuntimeException("Cannot read file: $filePath");
        }
        
        $this->parseElfHeader($content, $binary);
        $this->parseSections($content, $binary);
        $this->parseSymbols($content, $binary);
        $this->parseStrings($content, $binary);
        
        return $binary;
    }
    
    public function supports(string $filePath): bool
    {
        $content = file_get_contents($filePath, false, null, 0, 4);
        return str_starts_with($content, "\x7fELF");
    }
    
    private function parseElfHeader(string $content, Binary $binary): void
    {
        // Parse ELF header (simplified)
        $header = unpack('C4magic/Vclass/Vdata/Vversion/Vabi', substr($content, 0, 16));
        
        $binary->setMetadata('elf_class', $header['class']);
        $binary->setMetadata('elf_data', $header['data']);
        $binary->setMetadata('elf_version', $header['version']);
        $binary->setMetadata('elf_abi', $header['abi']);
    }
    
    private function parseSections(string $content, Binary $binary): void
    {
        // Simplified section parsing
        $binary->addSection('.text', [
            'type' => 'PROGBITS',
            'flags' => 'AX',
            'size' => strlen($content) / 4, // Simplified
        ]);
        
        $binary->addSection('.data', [
            'type' => 'PROGBITS',
            'flags' => 'WA',
            'size' => strlen($content) / 8, // Simplified
        ]);
    }
    
    private function parseSymbols(string $content, Binary $binary): void
    {
        // Look for common suspicious imports
        $suspiciousImports = [
            'system', 'exec', 'popen', 'dlopen', 'dlsym',
            'curl_easy_perform', 'curl_easy_init',
            'socket', 'connect', 'send', 'recv',
            'ptrace', 'fork', 'waitpid',
        ];
        
        foreach ($suspiciousImports as $import) {
            if (str_contains($content, $import)) {
                $binary->addImport($import);
            }
        }
    }
    
    private function parseStrings(string $content, Binary $binary): void
    {
        // Extract printable strings
        preg_match_all('/[\x20-\x7E]{4,}/', $content, $matches);
        
        foreach ($matches[0] as $string) {
            // Filter out common false positives
            if (strlen($string) > 4 && !preg_match('/^[A-Z_]+$/', $string)) {
                $binary->addString($string);
            }
        }
        
        // Check for high entropy sections (packed/obfuscated)
        $this->calculateEntropy($content, $binary);
    }
    
    private function calculateEntropy(string $content, Binary $binary): void
    {
        $chunkSize = 1024;
        $chunks = str_split($content, $chunkSize);
        
        foreach ($chunks as $i => $chunk) {
            $entropy = $this->calculateShannonEntropy($chunk);
            $binary->setEntropy("chunk_$i", $entropy);
            
            if ($entropy > 7.5) {
                $binary->setIsPacked(true);
            }
        }
    }
    
    private function calculateShannonEntropy(string $data): float
    {
        $length = strlen($data);
        if ($length === 0) {
            return 0.0;
        }
        
        $frequencies = array_count_values(str_split($data));
        $entropy = 0.0;
        
        foreach ($frequencies as $freq) {
            $p = $freq / $length;
            $entropy -= $p * log($p, 2);
        }
        
        return $entropy;
    }
}