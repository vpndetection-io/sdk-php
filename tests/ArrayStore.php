<?php

declare(strict_types=1);

namespace VPNDetection\Tests;

use DateInterval;
use Psr\SimpleCache\CacheInterface;
use RuntimeException;

/**
 * A PSR-16 store in memory, standing in for a framework's cache, that records the
 * TTL of every write and can be made to fail as a store across the network does.
 * Its parameters are `mixed`: psr/simple-cache 1 types none, and may not be narrowed.
 */
final class ArrayStore implements CacheInterface
{
    /** @var array<string, mixed> */
    public array $values = [];

    /** @var list<null|int|DateInterval> */
    public array $ttls = [];

    /** @var array<string, null|int|DateInterval> The TTL each key was last written with. */
    public array $ttlByKey = [];

    public int $reads = 0;

    public bool $failing = false;

    /** Whether a write answers false, as a store that did not keep the value does. */
    public bool $refusing = false;

    public function get(mixed $key, mixed $default = null): mixed
    {
        $this->fail();
        $this->reads++;
        return $this->values[$key] ?? $default;
    }

    public function set(mixed $key, mixed $value, mixed $ttl = null): bool
    {
        $this->fail();
        if ($this->refusing) {
            return false;
        }
        $this->values[$key] = $value;
        $this->ttls[] = $ttl;
        $this->ttlByKey[$key] = $ttl;
        return true;
    }

    public function delete(mixed $key): bool
    {
        unset($this->values[$key]);
        return true;
    }

    public function clear(): bool
    {
        $this->values = [];
        return true;
    }

    public function getMultiple(mixed $keys, mixed $default = null): iterable
    {
        $this->fail();
        $this->reads++;
        $out = [];
        foreach ($keys as $key) {
            $out[$key] = $this->values[$key] ?? $default;
        }
        return $out;
    }

    public function setMultiple(mixed $values, mixed $ttl = null): bool
    {
        $this->fail();
        foreach ($values as $key => $value) {
            $this->values[$key] = $value;
        }
        $this->ttls[] = $ttl;
        return true;
    }

    public function deleteMultiple(mixed $keys): bool
    {
        foreach ($keys as $key) {
            unset($this->values[$key]);
        }
        return true;
    }

    public function has(mixed $key): bool
    {
        return array_key_exists($key, $this->values);
    }

    private function fail(): void
    {
        if ($this->failing) {
            throw new RuntimeException('the store is down');
        }
    }
}
