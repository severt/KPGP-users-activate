<?php
declare(strict_types=1);
namespace BitrixUserPilot;

require_once __DIR__ . '/reactivate.php';

final class FakePortal implements Portal
{
    public array $users;
    public array $writes = [];
    public bool $fail = false;
    public bool $damage = false;
    public bool $groupActive = true;
    public function __construct()
    {
        foreach ([123, 345, 567, 789, 900] as $id) {
            $this->users[$id] = ['id'=>$id, 'login'=>"user$id", 'external_auth'=>'', 'ACTIVE'=>'N', 'BLOCKED'=>'Y', 'LOGIN_ATTEMPTS'=>5, 'groups'=>[3=>['from'=>100,'to'=>200], 9=>['from'=>null,'to'=>null]]];
        }
        $this->users[345]['groups'][GROUP] = ['from'=>null,'to'=>null];
        $this->users[567] = desired($this->users[567]);
    }
    public function group(): array
    {
        if (!$this->groupActive) { throw new \RuntimeException('Group missing'); }
        return ['id'=>GROUP,'name'=>'Test group','active'=>'Y'];
    }
    public function state(int $id): array { return $this->users[$id] ?? throw new \RuntimeException('Missing user'); }
    public function append(int $id): void
    {
        $this->writes[] = ['append', $id];
        $this->users[$id]['groups'][GROUP] = ['from'=>null,'to'=>null];
        if ($this->damage) { unset($this->users[$id]['groups'][3]); }
        ksort($this->users[$id]['groups'], SORT_NUMERIC);
    }
    public function update(int $id, array $fields): void
    {
        $this->writes[] = ['update', $id];
        if ($this->fail) { throw new \RuntimeException('Simulated update failure'); }
        $this->users[$id] = array_replace($this->users[$id], $fields);
    }
}
function check(bool $ok, string $msg): void { if (!$ok) { throw new \RuntimeException($msg); } }
function throws(callable $fn): void { try { $fn(); } catch (\RuntimeException) { return; } throw new \RuntimeException('Expected exception'); }
function csv(string $text): array
{
    $path = tempnam(sys_get_temp_dir(), 'pilot-test-');
    if ($path === false) { throw new \RuntimeException('tempnam failed'); }
    try { file_put_contents($path, $text); return readIds($path); } finally { unlink($path); }
}
$ids = [123,345,567];
$audit = static function (string $event, array $data): void {};
$tests = [
    'Nullable login attempts validation' => function () { check(loginAttempts(null) === null && loginAttempts('0') === 0 && loginAttempts('5') === 5, 'normalization'); foreach (['bad', -1, 1.5, true, '1e2', '999999999999999999999999999'] as $v) { throws(fn()=>loginAttempts($v)); } },
    'NULL attempts preserved in dry-run and explicitly reset on apply' => function () use ($audit) { $f=new FakePortal(); $f->users[123]['LOGIN_ATTEMPTS']=null; $before=$f->users; $p=execute($f,[123],'/test',null,$audit); check($p['entries'][0]['before']['LOGIN_ATTEMPTS']===null && $p['entries'][0]['after']['LOGIN_ATTEMPTS']===0 && $f->users===$before && !$f->writes,'NULL dry-run'); $f->users[123]['LOGIN_ATTEMPTS']=0; throws(fn()=>execute($f,[123],'/test',token($p),$audit)); check(!$f->writes,'stale NULL token'); $f->users[123]['LOGIN_ATTEMPTS']=null; execute($f,[123],'/test',token($p),$audit); check($f->users[123]===desired($before[123]) && $f->writes===[['append',123],['update',123]],'NULL apply'); foreach ([345,567,789,900] as $id) { check($f->users[$id]===$before[$id],'other user changed'); } },

    'CSV BOM/CRLF/order/hard limit' => function () use ($ids) { check(csv("\xEF\xBB\xBFID;\r\n123;\r\n345;\r\n567;\r\n789;\r\n") === $ids, 'CSV scope'); },
    'CSV fewer than three' => function () { check(csv("ID;\n123;\n345;\n") === [123,345], 'short list'); },
    'CSV rejects malformed/empty/overflow/duplicate/ID=1' => function () { foreach (["X;\n123;", "ID;\n", "ID;\n0;", "ID;\n-1;", "ID;\n1;", "ID;\n123;345;", "ID;\n123;\n123;", "ID;\n2147483648;", "ID;\n123;\n345;\n567;\nBAD;", "ID;\n123;\n345;\n567;\n123;", "ID;\n0123;"] as $s) { throws(fn()=>csv($s)); } },
    'Scope rejects fourth ID' => function () { throws(fn()=>validateScope([123,345,567,789])); },
    'Dry-run no writes, no changes' => function () use ($ids,$audit) { $f=new FakePortal(); $before=$f->users; execute($f,$ids,'/test',null,$audit); check($f->users===$before && !$f->writes,'dry-run mutated'); },
    'Wrong or stale confirmation prevents all writes' => function () use ($ids,$audit) { $f=new FakePortal(); $p=plan($f,$ids,'/test'); $f->users[345]['LOGIN_ATTEMPTS']=6; throws(fn()=>execute($f,$ids,'/test',token($p),$audit)); throws(fn()=>execute($f,$ids,'/test',str_repeat('0',64),$audit)); check(!$f->writes,'unexpected writes'); },
    'Apply only intended users, preserves group dates and all other users' => function () use ($ids,$audit) { $f=new FakePortal(); $before=$f->users; $p=plan($f,$ids,'/test'); execute($f,$ids,'/test',token($p),$audit); foreach ($ids as $id) { check($f->users[$id]===desired($before[$id]),'target mismatch'); } foreach ([789,900] as $id) { check($f->users[$id]===$before[$id],'other user changed'); } check($f->writes===[['append',123],['update',123],['update',345]],'unexpected write calls'); },
    'Repeat is idempotent' => function () use ($ids,$audit) { $f=new FakePortal(); execute($f,$ids,'/test',token(plan($f,$ids,'/test')),$audit); $f->writes=[]; execute($f,$ids,'/test',token(plan($f,$ids,'/test')),$audit); check(!$f->writes,'repeat mutated'); },
    'Missing user or inactive group prevents writes' => function () use ($ids,$audit) { $f=new FakePortal(); unset($f->users[567]); throws(fn()=>execute($f,$ids,'/test',null,$audit)); $f=new FakePortal(); $f->groupActive=false; throws(fn()=>execute($f,$ids,'/test',null,$audit)); check(!$f->writes,'unexpected writes'); },
    'Administrator and dated target membership rejected' => function () use ($ids,$audit) { $f=new FakePortal(); $f->users[345]['groups'][1]=['from'=>null,'to'=>null]; throws(fn()=>execute($f,$ids,'/test',null,$audit)); $f=new FakePortal(); $f->users[345]['groups'][GROUP]=['from'=>1,'to'=>2]; throws(fn()=>execute($f,$ids,'/test',null,$audit)); check(!$f->writes,'unexpected writes'); },
    'Failure stops before next user' => function () use ($ids,$audit) { $f=new FakePortal(); $before=$f->users; $f->fail=true; throws(fn()=>execute($f,$ids,'/test',token(plan($f,$ids,'/test')),$audit)); check($f->users[345]===$before[345] && $f->users[567]===$before[567] && $f->users[789]===$before[789],'later user changed'); check($f->writes===[['append',123],['update',123]],'failure did not stop'); },
    'Group loss detected before account update' => function () use ($ids,$audit) { $f=new FakePortal(); $f->damage=true; throws(fn()=>execute($f,$ids,'/test',token(plan($f,$ids,'/test')),$audit)); check($f->writes===[['append',123]],'group loss not detected'); },
    'Argument parser fail closed' => function () { $base=['--root=/test','--csv=/tmp/in.csv']; check(!isset(parseArgs($base)['apply']),'default not dry'); foreach ([['--apply'],['--dry-run','--apply'],['--confirm='.str_repeat('a',64)],['--limit=4'],['--apply','--confirm=bad'],['--csv=/other']] as $extra) { throws(fn()=>parseArgs(array_merge($base,$extra))); } },
];
foreach ($tests as $name=>$test) { $test(); echo "PASS $name\n"; }
echo 'PASS ' . count($tests) . " tests; no Bitrix connection\n";
