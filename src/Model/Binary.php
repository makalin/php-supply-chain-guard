<?php

declare(strict_types=1);

namespace PSCG\Model;

class Binary
{
    private string $path;
    private string $format;
    private array $sections = [];
    private array $imports = [];
    private array $exports = [];
    private array $strings = [];
    private array $metadata = [];
    private ?string $signature = null;
    private bool $isStripped = false;
    private bool $isPacked = false;
    private array $entropy = [];

    public function __construct(string $path, string $format)
    {
        $this->path = $path;
        $this->format = $format;
    }

    public function getPath(): string
    {
        return $this->path;
    }

    public function getFormat(): string
    {
        return $this->format;
    }

    public function addSection(string $name, array $data): void
    {
        $this->sections[$name] = $data;
    }

    public function getSections(): array
    {
        return $this->sections;
    }

    public function addImport(string $import): void
    {
        $this->imports[] = $import;
    }

    public function getImports(): array
    {
        return $this->imports;
    }

    public function addExport(string $export): void
    {
        $this->exports[] = $export;
    }

    public function getExports(): array
    {
        return $this->exports;
    }

    public function addString(string $string): void
    {
        $this->strings[] = $string;
    }

    public function getStrings(): array
    {
        return $this->strings;
    }

    public function setMetadata(string $key, mixed $value): void
    {
        $this->metadata[$key] = $value;
    }

    public function getMetadata(?string $key = null): mixed
    {
        if ($key === null) {
            return $this->metadata;
        }
        
        return $this->metadata[$key] ?? null;
    }

    public function setSignature(?string $signature): void
    {
        $this->signature = $signature;
    }

    public function getSignature(): ?string
    {
        return $this->signature;
    }

    public function setIsStripped(bool $isStripped): void
    {
        $this->isStripped = $isStripped;
    }

    public function isStripped(): bool
    {
        return $this->isStripped;
    }

    public function setIsPacked(bool $isPacked): void
    {
        $this->isPacked = $isPacked;
    }

    public function isPacked(): bool
    {
        return $this->isPacked;
    }

    public function setEntropy(string $section, float $entropy): void
    {
        $this->entropy[$section] = $entropy;
    }

    public function getEntropy(?string $section = null): array|float|null
    {
        if ($section === null) {
            return $this->entropy;
        }
        
        return $this->entropy[$section] ?? null;
    }

    public function hasRwxSection(): bool
    {
        foreach ($this->sections as $section) {
            if (isset($section['flags']) && 
                str_contains($section['flags'], 'W') && 
                str_contains($section['flags'], 'X')) {
                return true;
            }
        }
        
        return false;
    }

    public function toArray(): array
    {
        return [
            'path' => $this->path,
            'format' => $this->format,
            'sections' => $this->sections,
            'imports' => $this->imports,
            'exports' => $this->exports,
            'strings' => $this->strings,
            'metadata' => $this->metadata,
            'signature' => $this->signature,
            'is_stripped' => $this->isStripped,
            'is_packed' => $this->isPacked,
            'entropy' => $this->entropy,
            'has_rwx_section' => $this->hasRwxSection(),
        ];
    }
}