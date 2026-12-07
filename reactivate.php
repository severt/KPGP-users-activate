<?php
declare(strict_types=1);

namespace BitrixUserPilot;

use RuntimeException;
use Throwable;

const GROUP = 73;
const LIMIT = 3;
const MAX_CSV = 5 * 1024 * 1024;

function positiveId(string $value): int
{
    if (!preg_match('/\A[1-9][0-9]{0,9}\z/D', $value) || (int)$value > 2147483647) {
        throw new RuntimeException('Invalid positive ID: ' . json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE));
    }
    return (int)$value;
}

/** Validate the entire input; never replace duplicate/invalid pilot entries with later ones. */
function readIds(string $path): array
{
    if (!is_file($path) || !is_readable($path)) {
        throw new RuntimeException('CSV is not a readable regular file');
    }
    $raw = file_get_contents($path, false, null, 0, MAX_CSV + 1);
    if ($raw === false || strlen($raw) > MAX_CSV) {
        throw new RuntimeException('CSV read failed or exceeds 5 MiB');
    }
    if (str_starts_with($raw, "\xEF\xBB\xBF")) {
        $raw = substr($raw, 3);
    }
    $lines = preg_split('/\r\n|\n|\r/', $raw);
    if ($lines === false || trim(array_shift($lines) ?? '') !== 'ID;') {
        throw new RuntimeException('Expected header ID;');
    }
    $ids = [];
    $seen = [];
    foreach ($lines as $i => $line) {
        $line = trim($line, " \t");
        if ($line === '') {
            continue;
        }
        if (!preg_match('/\A([1-9][0-9]{0,9});\z/D', $line, $match)) {
            throw new RuntimeException('Invalid CSV line ' . ($i + 2));
        }
        $id = positiveId($match[1]);
        if (isset($seen[$id])) {
            throw new RuntimeException("Duplicate ID $id on line " . ($i + 2));
        }
        $seen[$id] = true;
        if (count($ids) < LIMIT) {
            $ids[] = $id;
        }
    }
    validateScope($ids);
    return $ids;
}

function validateScope(array $ids): void
{
    if (!array_is_list($ids) || count($ids) < 1 || count($ids) > LIMIT || count(array_unique($ids, SORT_REGULAR)) !== count($ids)) {
        throw new RuntimeException('Invalid pilot scope');
    }
    foreach ($ids as $id) {
        if (!is_int($id) || $id <= 1 || $id > 2147483647) {
            throw new RuntimeException('Invalid or protected ID (ID=1 is protected)');
        }
    }
}

/** Preserve SQL NULL in the preview and confirmation token. */
function loginAttempts(mixed $value): ?int
{
    if ($value === null) { return null; }
    if (is_int($value) && $value >= 0) { return $value; }
    if (is_string($value) && preg_match('/\A(?:0|[1-9][0-9]*)\z/D', $value)
        && (string)(int)$value === $value) { return (int)$value; }
    throw new RuntimeException('Invalid LOGIN_ATTEMPTS value');
}

interface Portal
{
    public function group(): array;
    public function state(int $id): array;
    public function append(int $id): void;
    public function update(int $id, array $fields): void;
}

final class BitrixPortal implements Portal
{
    public function __construct(private readonly array $allowed)
    {
        validateScope($allowed);
        if (!is_callable([\CUser::class, 'AppendUserGroup'])) {
            throw new RuntimeException('CUser::AppendUserGroup is unavailable; no fallback');
        }
    }

    private function guard(int $id): void
    {
        if (!in_array($id, $this->allowed, true)) {
            throw new RuntimeException("ID $id outside pilot scope");
        }
    }

    public function group(): array
    {
        $row = \Bitrix\Main\GroupTable::getRowById(GROUP, ['select' => ['ID', 'ACTIVE', 'NAME']]);
        if (!$row || (int)$row['ID'] !== GROUP || $row['ACTIVE'] !== 'Y') {
            throw new RuntimeException('Group 73 missing or inactive');
        }
        return ['id' => GROUP, 'name' => (string)$row['NAME'], 'active' => 'Y'];
    }

    public function state(int $id): array
    {
        $this->guard($id);
        // Legacy API exposes LOGIN_ATTEMPTS even on versions where D7 does not map it.
        $fields = ['ID', 'LOGIN', 'ACTIVE', 'BLOCKED', 'LOGIN_ATTEMPTS', 'EXTERNAL_AUTH_ID'];
        $row = \CUser::GetByID($id)->Fetch();
        if (!$row || (int)$row['ID'] !== $id) {
            throw new RuntimeException("User $id not found");
        }
        if (array_diff($fields, array_keys($row)) !== []) {
            throw new RuntimeException("User $id: required fields unavailable");
        }
        $groups = [];
        $result = \Bitrix\Main\UserGroupTable::getList([
            'select' => ['GROUP_ID', 'DATE_ACTIVE_FROM', 'DATE_ACTIVE_TO'],
            'filter' => ['=USER_ID' => $id],
        ]);
        while ($g = $result->fetch()) {
            $gid = (int)$g['GROUP_ID'];
            if ($gid <= 0 || isset($groups[$gid])) {
                throw new RuntimeException("User $id: unexpected group data");
            }
            $groups[$gid] = [
                'from' => $g['DATE_ACTIVE_FROM']?->getTimestamp(),
                'to' => $g['DATE_ACTIVE_TO']?->getTimestamp(),
            ];
        }
        ksort($groups, SORT_NUMERIC);
        return [
            'id' => $id, 'login' => (string)$row['LOGIN'],
            'external_auth' => (string)$row['EXTERNAL_AUTH_ID'],
            'ACTIVE' => $row['ACTIVE'], 'BLOCKED' => $row['BLOCKED'],
            'LOGIN_ATTEMPTS' => loginAttempts($row['LOGIN_ATTEMPTS']), 'groups' => $groups,
        ];
    }

    public function append(int $id): void
    {
        $this->guard($id);
        \CUser::AppendUserGroup($id, [GROUP]);
    }

    public function update(int $id, array $fields): void
    {
        $this->guard($id);
        if ($fields === []) { throw new RuntimeException('Empty update fields'); }
        $allowedFields = ['ACTIVE' => 'Y', 'BLOCKED' => 'N', 'LOGIN_ATTEMPTS' => 0];
        foreach ($fields as $key => $value) {
            if (!array_key_exists($key, $allowedFields) || $allowedFields[$key] !== $value) {
                throw new RuntimeException('Invalid update fields');
            }
        }
        $user = new \CUser();
        if ($user->Update($id, $fields) !== true) {
            throw new RuntimeException("CUser::Update($id): " . strip_tags((string)$user->LAST_ERROR));
        }
    }
}

function desired(array $before): array
{
    $id = $before['id'];
    if (!in_array($before['ACTIVE'], ['Y', 'N'], true) || !in_array($before['BLOCKED'], ['Y', 'N'], true) || ($before['LOGIN_ATTEMPTS'] !== null && (!is_int($before['LOGIN_ATTEMPTS']) || $before['LOGIN_ATTEMPTS'] < 0))) {
        throw new RuntimeException("Unexpected account flags for ID $id");
    }
    if ($id === 1 || isset($before['groups'][1])) {
        throw new RuntimeException("Protected administrator ID $id");
    }
    // Do not silently override an existing time-limited assignment.
    if (isset($before['groups'][GROUP]) && $before['groups'][GROUP] !== ['from' => null, 'to' => null]) {
        throw new RuntimeException("ID $id already has a dated membership in group 73; manual review required");
    }
    $after = $before;
    $after['ACTIVE'] = 'Y';
    $after['BLOCKED'] = 'N';
    $after['LOGIN_ATTEMPTS'] = 0;
    $after['groups'][GROUP] = ['from' => null, 'to' => null];
    ksort($after['groups'], SORT_NUMERIC);
    return $after;
}

function plan(Portal $portal, array $ids, string $root): array
{
    validateScope($ids);
    $group = $portal->group();
    $entries = [];
    foreach ($ids as $id) {
        $before = $portal->state($id);
        if ($before['id'] !== $id) {
            throw new RuntimeException('API returned unexpected user ID');
        }
        $entries[] = ['before' => $before, 'after' => desired($before)];
    }
    return ['schema' => 1, 'root' => $root, 'group' => $group, 'entries' => $entries];
}

function encode(array $value): string
{
    return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
}

function token(array $plan): string
{
    return hash('sha256', encode($plan));
}

/** No writes unless the exact preview is confirmed. Stops at first error; no unsafe automatic rollback. */
function execute(Portal $portal, array $ids, string $root, ?string $confirm, callable $audit): array
{
    $p = plan($portal, $ids, $root);
    $audit('plan', $p);
    if ($confirm === null) {
        return $p;
    }
    if (!hash_equals(token($p), $confirm)) {
        throw new RuntimeException('Confirmation mismatch: run dry-run again');
    }
    // Recheck every target before the first write.
    if (plan($portal, $ids, $root) !== $p) {
        throw new RuntimeException('State changed during preflight');
    }
    foreach ($p['entries'] as $entry) {
        $before = $entry['before'];
        $after = $entry['after'];
        $id = $before['id'];
        try {
            if (!in_array($id, $ids, true) || $portal->group() !== $p['group'] || $portal->state($id) !== $before) {
                throw new RuntimeException('State or group changed before write');
            }
            if ($before === $after) {
                $audit('skip', ['id' => $id]);
                continue;
            }
            $expected = $before;
            if (!isset($before['groups'][GROUP])) {
                $audit('before_append', ['id' => $id, 'state' => $before]);
                $portal->append($id);
                $expected['groups'] = $after['groups'];
                if ($portal->state($id) !== $expected) {
                    throw new RuntimeException('Group append verification failed');
                }
                $audit('after_append', ['id' => $id, 'state' => $expected]);
            }
            $fields = [];
            foreach (['ACTIVE', 'BLOCKED', 'LOGIN_ATTEMPTS'] as $key) {
                if ($expected[$key] !== $after[$key]) {
                    $fields[$key] = $after[$key];
                }
            }
            if ($fields !== []) {
                if ($portal->state($id) !== $expected || $portal->group() !== $p['group']) {
                    throw new RuntimeException('State changed before account update');
                }
                $audit('before_update', ['id' => $id, 'fields' => $fields]);
                $portal->update($id, $fields);
            }
            $actual = $portal->state($id);
            if ($actual !== $after) {
                throw new RuntimeException('Final verification failed');
            }
            $audit('verified', ['id' => $id, 'state' => $actual]);
        } catch (Throwable $e) {
            $audit('error', ['id' => $id, 'message' => $e->getMessage()]);
            throw new RuntimeException("Stopped at ID $id; changes may be partial: " . $e->getMessage(), 0, $e);
        }
    }
    foreach ($p['entries'] as $entry) {
        if ($portal->state($entry['before']['id']) !== $entry['after']) {
            throw new RuntimeException('Final batch verification failed');
        }
    }
    $audit('complete', ['ids' => $ids]);
    return $p;
}

function parseArgs(array $args): array
{
    $opts = [];
    foreach ($args as $arg) {
        if (in_array($arg, ['--dry-run', '--apply'], true)) {
            $key = substr($arg, 2);
            $value = true;
        } elseif (preg_match('/\A--(root|csv|confirm)=(.+)\z/D', $arg, $m)) {
            [, $key, $value] = $m;
        } else {
            throw new RuntimeException('Unknown argument: ' . $arg);
        }
        if (array_key_exists($key, $opts)) {
            throw new RuntimeException('Duplicate argument: ' . $key);
        }
        $opts[$key] = $value;
    }
    if (!isset($opts['root'], $opts['csv']) || (isset($opts['apply']) && isset($opts['dry-run'])) || isset($opts['apply']) !== isset($opts['confirm']) || (isset($opts['confirm']) && !preg_match('/\A[a-f0-9]{64}\z/D', $opts['confirm']))) {
        throw new RuntimeException('Usage: php reactivate.php --root=/path --csv=/path [--dry-run | --apply --confirm=SHA256]');
    }
    return $opts;
}

function main(array $args): \Generator
{
    if (PHP_SAPI !== 'cli' || PHP_VERSION_ID < 80300) {
        throw new RuntimeException('CLI PHP >= 8.3 required');
    }
    $opts = parseArgs($args);
    $root = realpath($opts['root']);
    $csv = realpath($opts['csv']);
    if ($root === false || $csv === false || !is_file($root . '/bitrix/modules/main/include/prolog_before.php')) {
        throw new RuntimeException('Invalid portal root or CSV');
    }
    $prefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (str_starts_with(__DIR__ . DIRECTORY_SEPARATOR, $prefix) || str_starts_with($csv, $prefix)) {
        throw new RuntimeException('Keep script and CSV outside web document root');
    }
    $ids = readIds($csv);
    umask(0077);
    $lock = fopen(__DIR__ . '/pilot.lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
        throw new RuntimeException('Cannot acquire pilot lock');
    }
    $log = null;
    try {
        $logPath = __DIR__ . '/pilot-' . gmdate('Ymd-His') . '-' . bin2hex(random_bytes(6)) . '.jsonl';
        $log = fopen($logPath, 'x');
        if ($log === false) {
            throw new RuntimeException('Cannot create audit log');
        }
        $audit = static function (string $event, array $data) use ($log): void {
            $line = encode(['time' => gmdate('c'), 'event' => $event, 'data' => $data]) . PHP_EOL;
            if (fwrite($log, $line) !== strlen($line) || !fflush($log) || !fsync($log)) {
                throw new RuntimeException('Audit write failed');
            }
        };
        // Bootstrap at global scope, before any stdout output.
        prepareBootstrap($root);
        yield $root;
        echo 'MODE=' . (isset($opts['apply']) ? 'APPLY' : 'DRY-RUN') . PHP_EOL;
        echo 'IDS=' . implode(',', $ids) . PHP_EOL . 'AUDIT=' . $logPath . PHP_EOL;
        $portal = new BitrixPortal($ids);
        $p = execute($portal, $ids, $root, $opts['confirm'] ?? null, $audit);
        echo json_encode($p, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . PHP_EOL;
        echo 'CONFIRM=' . token($p) . PHP_EOL;
        echo isset($opts['apply']) ? "SUCCESS: verified\n" : "DRY-RUN: no user write API called\n";
        return 0;
    } finally {
        if (is_resource($log)) { fclose($log); }
        flock($lock, LOCK_UN);
        fclose($lock);
    }
}

function prepareBootstrap(string $root): void
{
    // The actual require is executed at global scope below.
    $_SERVER['DOCUMENT_ROOT'] = $root;
    $_SERVER['SCRIPT_FILENAME'] = $root . '/index.php';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    if (!chdir($root)) { throw new RuntimeException('Cannot enter portal root'); }
    foreach (['NO_KEEP_STATISTIC', 'NOT_CHECK_PERMISSIONS', 'NO_AGENT_CHECK', 'DisableEventsCheck'] as $flag) {
        if (!defined($flag)) { define($flag, true); }
    }
    if (!defined('NO_AGENT_STATISTIC')) { define('NO_AGENT_STATISTIC', 'Y'); }
}

if (isset($_SERVER['SCRIPT_FILENAME']) && realpath($_SERVER['SCRIPT_FILENAME']) === __FILE__) {
    if (PHP_SAPI !== 'cli') { http_response_code(403); exit; }
    try {
        $bitrixPilotRunner = main(array_slice($argv, 1));
        $bitrixPilotRoot = $bitrixPilotRunner->current();
        if (headers_sent($file, $line)) {
            throw new RuntimeException("Output before Bitrix bootstrap: $file:$line");
        }
        require_once $bitrixPilotRoot . '/bitrix/modules/main/include/prolog_before.php';
        $bitrixPilotRunner->next();
        exit($bitrixPilotRunner->getReturn());
    } catch (Throwable $e) {
        unset($bitrixPilotRunner);
        fwrite(STDERR, 'ERROR: ' . $e->getMessage() . PHP_EOL);
        exit(1);
    }
}
