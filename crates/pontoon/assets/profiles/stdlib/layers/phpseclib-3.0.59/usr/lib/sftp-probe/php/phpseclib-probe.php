<?php
// sftp-probe probe for phpseclib 1.0, 2.0 and 3.0, on PHP 5.6 and later:
//   php phpseclib-probe.php DIR name
//   php phpseclib-probe.php DIR put|exec|shell HOST PORT USER [ARG...]
// DIR is an unpacked release, named phpseclib-VERSION, holding phpseclib/
// (and, for 3.0, constant_time_encoding/). Prints the one-line JSON report
// sftp-probe reads, and exits 0 only when the action succeeded.

$dir = $argv[1];
$args = array_slice($argv, 2);
$version = preg_replace('/^phpseclib-/', '', basename($dir));
$major = (int) $version;
$probe = 'phpseclib-' . $version;
if (isset($args[0]) && $args[0] === 'name') {
    echo $probe, "\n";
    exit(0);
}

$arity = array('put' => 6, 'exec' => 5, 'shell' => 4);
$action = isset($args[0]) ? $args[0] : '';
if (!isset($arity[$action]) || count($args) !== $arity[$action]) {
    fwrite(STDERR, "usage: put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER\n");
    exit(2);
}
// SFTP_PROBE_KEY names a key in OpenSSH's format to sign in with alone;
// KEY.pem beside it is the same key as PEM, which 1.0 and 2.0 read instead.
$key_path = (string) getenv('SFTP_PROBE_KEY');
$password = getenv('SFTP_PROBE_PASSWORD');
if ($key_path === '' && $password === false) {
    fwrite(STDERR, "set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY\n");
    exit(2);
}
list(, $host, $port, $user) = $args;
$port = (int) $port;

$report = array(
    'probe' => $probe, 'client' => 'phpseclib', 'version' => $version, 'action' => $action,
    'host' => $host, 'port' => $port, 'user' => $user, 'ok' => false, 'stage' => 'connect',
    'kex' => null, 'host_key' => null, 'cipher' => null, 'mac' => null, 'fingerprint' => null,
    'auth' => $key_path === '' ? 'password' : 'publickey', 'key_alg' => null,
    'exit_status' => null, 'stdout' => null, 'stderr' => null, 'error' => null, 'log' => null,
);
// 1.0 and 2.0 report trouble as notices, 3.0 as exceptions; both land here.
$errors = array();
set_error_handler(function ($level, $message) use (&$errors) {
    $errors[] = $message;
    return true;
});

// The packet log: names for every version, and for 1.0 and 2.0, whose
// negotiated algorithms are not exposed, each packet's payload, from which
// both KEXINITs are read.
define('NET_SSH2_LOGGING', $major >= 3 ? 1 : 2);
if ($major === 1) {
    set_include_path($dir . '/phpseclib' . PATH_SEPARATOR . get_include_path());
    require 'Net/SFTP.php';
    $ssh2 = 'Net_SSH2';
    $sftp = 'Net_SFTP';
    $local_file = NET_SFTP_LOCAL_FILE;
} else {
    $roots = $major === 2
        ? array('phpseclib\\' => $dir . '/phpseclib/')
        : array('phpseclib3\\' => $dir . '/phpseclib/', 'ParagonIE\\ConstantTime\\' => $dir . '/constant_time_encoding/src/');
    spl_autoload_register(function ($class) use ($roots) {
        foreach ($roots as $prefix => $root) {
            if (strpos($class, $prefix) === 0) {
                $file = $root . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
                if (is_file($file)) {
                    require $file;
                }
            }
        }
    });
    $ns = $major === 2 ? '\\phpseclib\\Net\\' : '\\phpseclib3\\Net\\';
    $ssh2 = $ns . 'SSH2';
    $sftp = $ns . 'SFTP';
    $local_file = 1; // SFTP::SOURCE_LOCAL_FILE in both
}

function tail($text)
{
    return ($text === null || $text === '') ? null : substr($text, -4096);
}

// The name-lists of a KEXINIT payload (its type byte already gone).
function kexinit_lists($payload)
{
    $lists = array();
    $at = 16; // the cookie
    for ($i = 0; $i < 10 && $at + 4 <= strlen($payload); $i++) {
        $length = unpack('N', substr($payload, $at, 4));
        $lists[] = explode(',', substr($payload, $at + 4, $length[1]));
        $at += 4 + $length[1];
    }
    return $lists;
}

function first_common($mine, $theirs)
{
    foreach ($mine as $name) {
        if (in_array($name, $theirs, true)) {
            return $name;
        }
    }
    return null;
}

function observe($ssh, $major, &$report)
{
    $names = $major >= 3 ? $ssh->getLog() : $ssh->message_number_log;
    if (!is_array($names)) {
        $names = array();
    }
    $seen = implode("\n", $names);
    if (strpos($seen, '<- ') !== false || $ssh->getServerIdentification()) {
        $report['stage'] = 'handshake';
    }
    if (strpos($seen, 'NEWKEYS') !== false) {
        $report['stage'] = 'auth';
    }
    if ($major >= 3) {
        if ($report['stage'] === 'auth') {
            $agreed = $ssh->getAlgorithmsNegotiated();
            $report['kex'] = $agreed['kex'];
            $report['host_key'] = $agreed['hostkey'];
            $report['cipher'] = $agreed['client_to_server']['crypt'];
            $report['mac'] = $agreed['client_to_server']['mac'];
        }
    } else {
        $mine = $theirs = null;
        foreach ($names as $i => $name) {
            if (strpos($name, 'NET_SSH2_MSG_KEXINIT') === false || !isset($ssh->message_log[$i])) {
                continue;
            }
            if (strpos($name, '->') === 0 && $mine === null) {
                $mine = kexinit_lists($ssh->message_log[$i]);
            } elseif (strpos($name, '<-') === 0 && $theirs === null) {
                $theirs = kexinit_lists($ssh->message_log[$i]);
            }
        }
        if ($mine && $theirs && count($mine) >= 5 && count($theirs) >= 5) {
            $report['kex'] = first_common($mine[0], $theirs[0]);
            $report['host_key'] = first_common($mine[1], $theirs[1]);
            $report['cipher'] = first_common($mine[2], $theirs[2]);
            $report['mac'] = first_common($mine[4], $theirs[4]);
        }
    }
    // A host key is only fetched once the key exchange is done, since
    // fetching it starts one.
    if ($report['stage'] === 'auth') {
        $key = $ssh->getServerPublicHostKey();
        if (is_string($key) && strpos($key, ' ') !== false) {
            list($type, $blob) = explode(' ', $key, 3);
            if ($report['host_key'] === null) {
                $report['host_key'] = $type;
            }
            $report['fingerprint'] = 'SHA256:' . rtrim(base64_encode(hash('sha256', base64_decode($blob), true)), '=');
        }
    }
    if ($report['mac'] === '' || $report['mac'] === false) {
        $report['mac'] = null;
    }
    return $names;
}

// The key to sign in with, as each version reads it, and the algorithm it
// signs with: 1.0 and 2.0 take RSA keys alone and sign them with ssh-rsa,
// having no rsa-sha2; 3.0 reads any key, and signs an RSA one with the
// first of rsa-sha2-256, rsa-sha2-512 and ssh-rsa the server lists in
// server-sig-algs (ssh-rsa when it sends none), as its privatekey_login does.
function load_key($key_path, $major, &$report)
{
    $type = null;
    if (is_readable($key_path . '.pub')) {
        $words = explode(' ', trim(file_get_contents($key_path . '.pub')));
        $type = $words[0];
    }
    $report['key_alg'] = $type;
    if ($major >= 3) {
        return \phpseclib3\Crypt\PublicKeyLoader::load(file_get_contents($key_path));
    }
    if ($type !== 'ssh-rsa' || !is_readable($key_path . '.pem')) {
        throw new Exception("phpseclib $major.0 signs in with RSA keys only, not " . ($type ? $type : 'this key'));
    }
    $key = $major === 1 ? new Crypt_RSA() : new \phpseclib\Crypt\RSA();
    if (!$key->loadKey(file_get_contents($key_path . '.pem'))) {
        throw new Exception('cannot read ' . $key_path . '.pem');
    }
    return $key;
}

function rsa_signature($ssh, &$report)
{
    if ($report['key_alg'] !== 'ssh-rsa') {
        return;
    }
    // Declared on SSH2, which SFTP extends.
    $property = new ReflectionProperty('phpseclib3\\Net\\SSH2', 'supported_private_key_algorithms');
    $property->setAccessible(true);
    $offered = $property->getValue($ssh);
    $report['key_alg'] = 'ssh-rsa';
    if (is_array($offered)) {
        foreach (array('rsa-sha2-256', 'rsa-sha2-512', 'ssh-rsa') as $algo) {
            if (in_array($algo, $offered, true)) {
                $report['key_alg'] = $algo;
                break;
            }
        }
    }
}

if ($key_path !== '' && $major === 1) {
    require_once 'Crypt/RSA.php';
}

$ssh = null;
$names = array();
$key_unusable = false;
try {
    // SFTP starts its subsystem as it signs in, so exec and shell use SSH2.
    $class = $action === 'put' ? $sftp : $ssh2;
    $ssh = new $class($host, $port, 10);
    if ($key_path === '') {
        $signed_in = $ssh->login($user, $password);
    } else {
        try {
            $key = load_key($key_path, $major, $report);
        } catch (Exception $e) {
            $key_unusable = true;
            throw $e;
        }
        $signed_in = $ssh->login($user, $key);
        if ($major >= 3) {
            rsa_signature($ssh, $report);
        }
    }
    $names = observe($ssh, $major, $report);
    if (!$signed_in) {
        throw new Exception('sign-in failed');
    }
    $report['stage'] = 'session';
    if (method_exists($ssh, 'enableQuietMode')) {
        $ssh->enableQuietMode();
    }
    if ($action === 'put') {
        if (!$ssh->put($args[5], $args[4], $local_file)) {
            throw new Exception('put failed');
        }
        $report['ok'] = true;
    } elseif ($action === 'exec') {
        $out = $ssh->exec($args[4]);
        if ($out === false) {
            throw new Exception('the server refused the exec request');
        }
        $report['ok'] = true;
        $report['stdout'] = tail($out);
        $report['stderr'] = tail($ssh->getStdError());
    } else {
        $ssh->setTimeout(5);
        if ($ssh->write("exit\n") === false) {
            throw new Exception('the server refused the shell request');
        }
        $report['ok'] = true;
        $out = $ssh->read('/\A\z ever/', $major === 1 ? NET_SSH2_READ_REGEX : 2);
        $report['stdout'] = tail(is_string($out) ? $out : null);
    }
    if ($report['ok']) {
        $report['stage'] = 'done';
        $status = method_exists($ssh, 'getExitStatus') ? $ssh->getExitStatus() : $ssh->exit_status;
        if ($action !== 'put' && $status !== null && $status !== false) {
            $report['exit_status'] = (int) $status;
        }
    }
} catch (Exception $e) {
    $errors[] = $e->getMessage();
} catch (Error $e) {
    $errors[] = get_class($e) . ': ' . $e->getMessage();
}
// A failure before sign-in reads the stage it reached from the log; one
// after it (a refused exec) stays at session, which observe would undo.
if ($key_unusable) {
    // A key this version cannot sign in with fails at auth, whatever the
    // connection had reached.
    $names = observe($ssh, $major, $report);
    $report['stage'] = 'auth';
} elseif ($ssh !== null && !$report['ok'] && $report['stage'] !== 'session') {
    $names = observe($ssh, $major, $report);
} elseif ($ssh !== null && !$report['ok']) {
    $stage = $report['stage'];
    $names = observe($ssh, $major, $report);
    $report['stage'] = $stage;
}
if (!$report['ok'] && $errors) {
    $report['error'] = implode("\n", array_slice($errors, -3));
}
$report['log'] = tail(implode("\n", array_merge($names, $errors)));
// Only a key that signed in has an algorithm to report.
if ($report['stage'] !== 'session' && $report['stage'] !== 'done') {
    $report['key_alg'] = null;
}
// json_encode refuses text that is not UTF-8, as a terminal's may not be.
foreach ($report as $field => $value) {
    if (is_string($value) && !preg_match('//u', $value)) {
        $report[$field] = preg_replace('/[\x80-\xff]/', '?', $value);
    }
}
echo json_encode($report, JSON_UNESCAPED_SLASHES), "\n";
exit($report['ok'] ? 0 : 1);
