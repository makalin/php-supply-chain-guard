<?php

declare(strict_types=1);

namespace PSCG\Config;

use Symfony\Component\Yaml\Yaml;

class ConfigManager
{
    private array $config = [];
    private string $configFile;

    public function __construct(string $configFile = 'pscg.yaml')
    {
        $this->configFile = $configFile;
        $this->loadConfig();
    }

    public function loadConfig(): void
    {
        if (file_exists($this->configFile)) {
            $this->config = Yaml::parseFile($this->configFile);
        } else {
            $this->config = $this->getDefaultConfig();
        }
    }

    public function getConfig(): array
    {
        return $this->config;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $keys = explode('.', $key);
        $value = $this->config;
        
        foreach ($keys as $k) {
            if (!isset($value[$k])) {
                return $default;
            }
            $value = $value[$k];
        }
        
        return $value;
    }

    public function set(string $key, mixed $value): void
    {
        $keys = explode('.', $key);
        $config = &$this->config;
        
        foreach ($keys as $k) {
            if (!isset($config[$k])) {
                $config[$k] = [];
            }
            $config = &$config[$k];
        }
        
        $config = $value;
    }

    public function saveConfig(): void
    {
        file_put_contents($this->configFile, Yaml::dump($this->config, 4));
    }

    private function getDefaultConfig(): array
    {
        return [
            'severity' => 'low',
            'fail_on' => 'high',
            'rules' => [
                'rules/builtin',
            ],
            'allow' => [],
            'scan' => [
                'include' => ['**/*.so', '**/*.dll', '**/*.dylib'],
                'exclude' => ['**/*.dbg', '**/*.pdb'],
            ],
            'signing' => [
                'authenticode' => true,
            ],
        ];
    }
}