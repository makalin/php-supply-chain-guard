<?php

declare(strict_types=1);

namespace PSCG\Baseline;

use PSCG\ScanResult;
use PSCG\ScanItem;

class BaselineManager
{
    public function createBaseline(ScanResult $result, string $outputFile): void
    {
        $baseline = [
            'version' => '1.0',
            'created' => date('c'),
            'items' => [],
        ];
        
        foreach ($result->getItems() as $item) {
            $baseline['items'][] = [
                'path' => $item->getPath(),
                'sha256' => $item->getSha256(),
                'severity' => $item->getSeverity(),
                'metadata' => $item->getBinary()->toArray(),
            ];
        }
        
        file_put_contents($outputFile, json_encode($baseline, JSON_PRETTY_PRINT));
    }

    public function verifyBaseline(ScanResult $result, string $baselineFile): BaselineVerificationResult
    {
        if (!file_exists($baselineFile)) {
            throw new \RuntimeException("Baseline file not found: $baselineFile");
        }
        
        $baseline = json_decode(file_get_contents($baselineFile), true);
        if (!$baseline) {
            throw new \RuntimeException("Invalid baseline file format");
        }
        
        $verificationResult = new BaselineVerificationResult();
        
        // Create lookup table for baseline items
        $baselineItems = [];
        foreach ($baseline['items'] as $item) {
            $baselineItems[$item['path']] = $item;
        }
        
        // Check current items against baseline
        foreach ($result->getItems() as $item) {
            $path = $item->getPath();
            
            if (!isset($baselineItems[$path])) {
                $verificationResult->addNewItem($item);
            } else {
                $baselineItem = $baselineItems[$path];
                
                if ($baselineItem['sha256'] !== $item->getSha256()) {
                    $verificationResult->addChangedItem($item, $baselineItem);
                } else {
                    $verificationResult->addUnchangedItem($item);
                }
            }
        }
        
        // Check for removed items
        foreach ($baselineItems as $path => $baselineItem) {
            $found = false;
            foreach ($result->getItems() as $item) {
                if ($item->getPath() === $path) {
                    $found = true;
                    break;
                }
            }
            
            if (!$found) {
                $verificationResult->addRemovedItem($baselineItem);
            }
        }
        
        return $verificationResult;
    }
}