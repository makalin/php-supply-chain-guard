<?php

declare(strict_types=1);

namespace PSCG\Parser;

use PSCG\Model\Binary;

class MachOParser implements BinaryParserInterface
{
    public function parse(string $filePath): Binary
    {
        $binary = new Binary($filePath, 'macho');
        
        $content = file_get_contents($filePath);
        if ($content === false) {
            throw new \RuntimeException("Cannot read file: $filePath");
        }
        
        $this->parseMachOHeader($content, $binary);
        $this->parseSections($content, $binary);
        $this->parseImports($content, $binary);
        $this->parseStrings($content, $binary);
        
        return $binary;
    }
    
    public function supports(string $filePath): bool
    {
        $content = file_get_contents($filePath, false, null, 0, 4);
        return str_starts_with($content, "\xfe\xed\xfa") || 
               str_starts_with($content, "\xce\xfa\xed\xfe") ||
               str_starts_with($content, "\xcf\xfa\xed\xfe");
    }
    
    private function parseMachOHeader(string $content, Binary $binary): void
    {
        // Parse Mach-O magic
        $magic = unpack('Vmagic', substr($content, 0, 4));
        
        $binary->setMetadata('macho_magic', $magic['magic']);
        
        // Determine architecture
        $arch = match ($magic['magic']) {
            0xfeedface => 'i386',
            0xcefaedfe => 'x86_64',
            0xfeedfacf => 'arm64',
            0xcffaedfe => 'arm64',
            default => 'unknown',
        };
        
        $binary->setMetadata('macho_arch', $arch);
    }
    
    private function parseSections(string $content, Binary $binary): void
    {
        // Simplified section parsing
        $binary->addSection('__TEXT', [
            'flags' => 'S_REGULAR',
            'attributes' => 'S_ATTR_PURE_INSTRUCTIONS',
        ]);
        
        $binary->addSection('__DATA', [
            'flags' => 'S_REGULAR',
            'attributes' => 'S_ATTR_NONE',
        ]);
    }
    
    private function parseImports(string $content, Binary $binary): void
    {
        // Look for common suspicious imports
        $suspiciousImports = [
            'system', 'exec', 'popen', 'dlopen', 'dlsym',
            'curl_easy_perform', 'curl_easy_init',
            'socket', 'connect', 'send', 'recv',
            'ptrace', 'fork', 'waitpid',
            'NSWorkspace', 'NSApplication',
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
        
        // Check for high entropy sections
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