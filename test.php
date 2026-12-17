<?php
declare(strict_types=1);
// Pure-logic test runner: loads lib/*.php, then executes tests/*_test.php assertions.
// Run with assertion support enabled, e.g. php -d zend.assertions=1 -d assert.exception=1 test.php
ini_set('assert.exception', '1');
ini_set('assert.active', '1');

$files = glob(__DIR__ . '/lib/*.php');
if ($files === false) {
    fwrite(STDERR, "cannot list lib/\n");
    exit(1);
}
sort($files);
foreach ($files as $file) {
    require_once $file;
}
$tests = glob(__DIR__ . '/tests/*_test.php');
if ($tests === false) {
    fwrite(STDERR, "cannot list tests/\n");
    exit(1);
}
sort($tests);
foreach ($tests as $test) {
    require_once $test;
}

echo "ok\n";
