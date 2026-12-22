<?php
declare(strict_types=1);

// Shared server-side state under /var/lib/iserv-tfk-manager:
// pools.json (ranges + peaks), usage.csv (append-only samples), history.jsonl (run history).

function state_path(string $name): string
{
    if (!preg_match('/^[A-Za-z0-9_.-]+$/', $name)) {
        throw new InvalidArgumentException('Ungültiger Zustandsname.');
    }
    return tfk_state_dir() . '/' . $name;
}

function state_read_json(string $name, mixed $default = null): mixed
{
    $file = state_path($name);
    if (!is_file($file)) {
        return $default;
    }
    $raw = @file_get_contents($file);
    if ($raw === false || trim($raw) === '') {
        return $default;
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : $default;
}

/** Atomic write via temp file + rename. */
function state_write_json(string $name, array $data): void
{
    $dir = tfk_state_dir();
    tfk_ensure_dir($dir, 0700);
    $file = state_path($name);
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    if ($json === false) {
        throw new RuntimeException('Zustand konnte nicht kodiert werden.');
    }
    $tmp = @tempnam($dir, '.tmp-');
    if ($tmp === false) {
        throw new RuntimeException('Zustand konnte nicht gespeichert werden.');
    }
    @chmod($tmp, 0600);
    if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === false) {
        @unlink($tmp);
        throw new RuntimeException('Zustand konnte nicht gespeichert werden.');
    }
    if (!@rename($tmp, $file)) {
        // Windows cannot always replace an existing destination.
        @unlink($file);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            throw new RuntimeException('Zustand konnte nicht gespeichert werden.');
        }
    }
    @chmod($file, 0600);
}

/** Run $fn while holding an exclusive lock, for read-change-write of one state file. */
function state_with_lock(string $name, callable $fn): mixed
{
    tfk_ensure_dir(tfk_state_dir(), 0700);
    $fh = @fopen(state_path('.' . $name . '.lock'), 'c');
    if ($fh === false) {
        throw new RuntimeException('Zustand konnte nicht gesperrt werden.');
    }
    try {
        if (!flock($fh, LOCK_EX)) {
            throw new RuntimeException('Zustand konnte nicht gesperrt werden.');
        }
        return $fn();
    } finally {
        fclose($fh);
    }
}

/** Append text under an exclusive lock; writes $header first when the file is new/empty. */
function state_append_file(string $name, string $header, string $text): void
{
    $dir = tfk_state_dir();
    tfk_ensure_dir($dir, 0700);
    $file = state_path($name);
    $fh = @fopen($file, 'c+');
    if ($fh === false) {
        throw new RuntimeException('Datei konnte nicht geöffnet werden: ' . $name);
    }
    try {
        if (!flock($fh, LOCK_EX)) {
            throw new RuntimeException('Datei konnte nicht gesperrt werden: ' . $name);
        }
        $stat = fstat($fh);
        $size = is_array($stat) ? (int)$stat['size'] : 0;
        if ($size === 0 && $header !== '') {
            if (fwrite($fh, $header) === false) {
                throw new RuntimeException('Datei konnte nicht geschrieben werden: ' . $name);
            }
        }
        if (fseek($fh, 0, SEEK_END) !== 0 || fwrite($fh, $text) === false) {
            throw new RuntimeException('Datei konnte nicht geschrieben werden: ' . $name);
        }
        fflush($fh);
        flock($fh, LOCK_UN);
    } finally {
        fclose($fh);
    }
    @chmod($file, 0600);
}

function state_file_text(string $name): ?string
{
    $file = state_path($name);
    if (!is_file($file)) {
        return null;
    }
    $raw = @file_get_contents($file);
    return $raw === false ? null : $raw;
}

/** Append one run-history entry with the acting IServ user. */
function state_record_history(string $user, array $lines): void
{
    $entry = [
        'timestamp' => date('c'),
        'user' => $user,
        'lines' => array_values(array_map('strval', $lines)),
    ];
    state_append_file('history.jsonl', '', json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n");
}

/** All run-history entries, newest first. */
function state_history(): array
{
    $raw = state_file_text('history.jsonl');
    if ($raw === null || trim($raw) === '') {
        return [];
    }
    $out = [];
    $rows = preg_split('/\r?\n/', trim($raw)) ?: [];
    foreach (array_reverse($rows) as $row) {
        if (trim($row) === '') {
            continue;
        }
        $v = json_decode($row, true);
        if (!is_array($v)) {
            continue;
        }
        $lines = $v['lines'] ?? [];
        $lines = is_array($lines) ? array_map('strval', $lines) : [];
        $out[] = [
            'timestamp' => (string)($v['timestamp'] ?? ''),
            'user' => (string)($v['user'] ?? ''),
            'text' => implode("\n", $lines),
        ];
    }
    return $out;
}
