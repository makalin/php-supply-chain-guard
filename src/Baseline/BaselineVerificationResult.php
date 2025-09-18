<?php

declare(strict_types=1);

namespace PSCG\Baseline;

use PSCG\ScanItem;

class BaselineVerificationResult
{
    private array $newItems = [];
    private array $changedItems = [];
    private array $unchangedItems = [];
    private array $removedItems = [];

    public function addNewItem(ScanItem $item): void
    {
        $this->newItems[] = $item;
    }

    public function addChangedItem(ScanItem $item, array $baselineItem): void
    {
        $this->changedItems[] = [
            'current' => $item,
            'baseline' => $baselineItem,
        ];
    }

    public function addUnchangedItem(ScanItem $item): void
    {
        $this->unchangedItems[] = $item;
    }

    public function addRemovedItem(array $baselineItem): void
    {
        $this->removedItems[] = $baselineItem;
    }

    public function getNewItems(): array
    {
        return $this->newItems;
    }

    public function getChangedItems(): array
    {
        return $this->changedItems;
    }

    public function getUnchangedItems(): array
    {
        return $this->unchangedItems;
    }

    public function getRemovedItems(): array
    {
        return $this->removedItems;
    }

    public function hasChanges(): bool
    {
        return !empty($this->newItems) || !empty($this->changedItems) || !empty($this->removedItems);
    }

    public function getSummary(): array
    {
        return [
            'new' => count($this->newItems),
            'changed' => count($this->changedItems),
            'unchanged' => count($this->unchangedItems),
            'removed' => count($this->removedItems),
            'has_changes' => $this->hasChanges(),
        ];
    }
}