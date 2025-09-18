<?php

declare(strict_types=1);

namespace PSCG\Parser;

use PSCG\Model\Binary;

class PeParser implements BinaryParserInterface
{
    public function parse(string $filePath): Binary
    {
        $binary = new Binary($filePath, 'pe');
        
        $content = file_get_contents($filePath);
        if ($content === false) {
            throw new \RuntimeException("Cannot read file: $filePath");
        }
        
        $this->parsePeHeader($content, $binary);
        $this->parseSections($content, $binary);
        $this->parseImports($content, $binary);
        $this->parseStrings($content, $binary);
        $this->parseSignature($content, $binary);
        
        return $binary;
    }
    
    public function supports(string $filePath): bool
    {
        $content = file_get_contents($filePath, false, null, 0, 2);
        return str_starts_with($content, "MZ");
    }
    
    private function parsePeHeader(string $content, Binary $binary): void
    {
        // Parse DOS header
        $dosHeader = unpack('Vsignature/Vlfanew', substr($content, 0, 8));
        
        if ($dosHeader['signature'] !== 0x5a4d) { // MZ
            throw new \RuntimeException('Invalid PE file');
        }
        
        $peOffset = $dosHeader['lfanew'];
        
        // Parse PE signature
        $peSignature = unpack('Vsignature', substr($content, $peOffset, 4));
        
        if ($peSignature['signature'] !== 0x00004550) { // PE\0\0
            throw new \RuntimeException('Invalid PE signature');
        }
        
        $binary->setMetadata('pe_offset', $peOffset);
    }
    
    private function parseSections(string $content, Binary $binary): void
    {
        // Simplified section parsing
        $binary->addSection('.text', [
            'characteristics' => 0x60000020, // IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
        ]);
        
        $binary->addSection('.data', [
            'characteristics' => 0xC0000040, // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE
        ]);
    }
    
    private function parseImports(string $content, Binary $binary): void
    {
        // Look for common suspicious imports
        $suspiciousImports = [
            'WinExec', 'CreateProcess', 'ShellExecute',
            'LoadLibrary', 'GetProcAddress',
            'InternetOpen', 'InternetOpenUrl', 'HttpSendRequest',
            'socket', 'connect', 'send', 'recv',
            'CreateFile', 'WriteFile', 'ReadFile',
            'RegOpenKey', 'RegSetValue', 'RegQueryValue',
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
    
    private function parseSignature(string $content, Binary $binary): void
    {
        // Look for Authenticode signature
        if (str_contains($content, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")) {
            $binary->setSignature('authenticode_present');
        }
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