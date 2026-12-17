<?php
declare(strict_types=1);

// Per-IServ-user OPNsense credential store. The password is encrypted with AES-256-GCM
// using a key only the service (and root) can read, so automatic re-login needs no prompt.
// File names are the IServ user id; ciphertext is bound to that id via additional data.

function creds_dir(): string
{
    return tfk_state_dir() . '/credentials';
}

function creds_path(int $uid): string
{
    if ($uid === 0) {
        throw new InvalidArgumentException('Ungültige Benutzer-ID.');
    }
    return creds_dir() . '/' . $uid . '.json';
}

function creds_aad(int $uid): string
{
    return 'iserv-tfk-manager|opnsense-credentials|' . $uid;
}

function creds_exists(int $uid): bool
{
    if ($uid === 0) {
        return false;
    }
    return is_file(creds_path($uid));
}

/** Remembered OPNsense username without decrypting the password; null when no record exists. */
function creds_username(int $uid): ?string
{
    if (!creds_exists($uid)) {
        return null;
    }
    $raw = @file_get_contents(creds_path($uid));
    if ($raw === false) {
        return null;
    }
    $data = json_decode($raw, true);
    if (!is_array($data) || !is_string($data['username'] ?? null)) {
        return null;
    }
    return $data['username'];
}

function creds_save(int $uid, string $username, string $password): void
{
    $dir = creds_dir();
    tfk_ensure_dir($dir, 0700);
    $key = tfk_secret();
    $iv = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($password, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, creds_aad($uid));
    if ($cipher === false || strlen($tag) !== 16) {
        throw new RuntimeException('Zugangsdaten konnten nicht verschlüsselt werden.');
    }
    $payload = [
        'v' => 1,
        'username' => $username,
        'iv' => base64_encode($iv),
        'tag' => base64_encode($tag),
        'data' => base64_encode($cipher),
    ];
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if ($json === false) {
        throw new RuntimeException('Zugangsdaten konnten nicht gespeichert werden.');
    }
    $file = creds_path($uid);
    $tmp = @tempnam($dir, '.cred-');
    if ($tmp === false) {
        throw new RuntimeException('Zugangsdaten konnten nicht gespeichert werden.');
    }
    @chmod($tmp, 0600);
    if (@file_put_contents($tmp, $json . "\n", LOCK_EX) === false) {
        @unlink($tmp);
        throw new RuntimeException('Zugangsdaten konnten nicht gespeichert werden.');
    }
    if (!@rename($tmp, $file)) {
        @unlink($file);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            throw new RuntimeException('Zugangsdaten konnten nicht gespeichert werden.');
        }
    }
    @chmod($file, 0600);
}

/**
 * Read and decrypt the saved OPNsense credentials.
 * Returns ['username' => string, 'password' => string], or null when no record exists.
 * Throws RuntimeException when the record is damaged or the key is unavailable.
 */
function creds_load(int $uid): ?array
{
    if (!creds_exists($uid)) {
        return null;
    }
    $raw = @file_get_contents(creds_path($uid));
    if ($raw === false) {
        throw new RuntimeException('Gespeicherte Zugangsdaten konnten nicht gelesen werden.');
    }
    $data = json_decode($raw, true);
    if (!is_array($data) || !is_string($data['username'] ?? null)) {
        throw new RuntimeException('Gespeicherte Zugangsdaten sind beschädigt.');
    }
    $iv = base64_decode((string)($data['iv'] ?? ''), true);
    $tag = base64_decode((string)($data['tag'] ?? ''), true);
    $cipher = base64_decode((string)($data['data'] ?? ''), true);
    if ($iv === false || strlen($iv) !== 12 || $tag === false || strlen($tag) !== 16 || $cipher === false) {
        throw new RuntimeException('Gespeicherte Zugangsdaten sind beschädigt.');
    }
    $key = tfk_secret();
    $password = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, creds_aad($uid));
    if ($password === false) {
        throw new RuntimeException('Gespeicherte Zugangsdaten konnten nicht entschlüsselt werden.');
    }
    return ['username' => $data['username'], 'password' => $password];
}

function creds_delete(int $uid): void
{
    if ($uid === 0) {
        return;
    }
    $file = creds_path($uid);
    if (is_file($file)) {
        @unlink($file);
    }
}
