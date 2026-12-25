<?php
// Exercise integrity references using only temporary files and stubbed HTTP.
require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\BaseReporter;
use Facheiro\Engine\Context;
use Facheiro\Engine\Http;
use Facheiro\Engine\IntegrityScanner;
use Facheiro\Engine\Scanner;

class IntegrityReferenceReporter extends BaseReporter
{
    public $findings = array();
    public $coverage;

    public function finding($severity, $type, $path, $detail, $context = array(), $meta = array())
    {
        $this->track($severity);
        $this->findings[] = compact('severity', 'type', 'path', 'detail');
    }

    public function summary($scan, $data, $text)
    {
        if ('coverage_integrity' === $scan) {
            $this->coverage = $data;
        }
    }

    public function progress($text)
    {
    }

    public function fatal($message)
    {
        throw new RuntimeException($message);
    }

    public function has_finding($severity, $type, $path, $detail = null)
    {
        foreach ($this->findings as $finding) {
            if ($severity === $finding['severity'] && $type === $finding['type'] && $path === $finding['path']
                && (null === $detail || 1 === preg_match($detail, $finding['detail']))) {
                return true;
            }
        }
        return false;
    }
}

class IntegrityReferenceHttp implements Http
{
    public $responses = array();

    public function get($url)
    {
        foreach ($this->responses as $part => $response) {
            if (false !== strpos($url, $part)) {
                return $response;
            }
        }
        throw new RuntimeException('unexpected HTTP request for ' . $url);
    }

    public function download($url, $dest)
    {
        throw new RuntimeException('unexpected download for ' . $url);
    }
}

function expect_reference($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function scan_references(array $options, Http $http)
{
    $reporter = new IntegrityReferenceReporter();
    Scanner::run_all(new IntegrityScanner(new Context($options, $reporter, $http)));
    return $reporter;
}

function expect_rejected_package(IntegrityReferenceReporter $result, $package, $label)
{
    expect_reference($result->has_finding('ERROR', 'INTEGRITY_INVALID_REFERENCE', $package), $label . ' should report an invalid reference');
    expect_reference(isset($result->coverage['reasons']['reference_invalid']) && 1 === $result->coverage['reasons']['reference_invalid']
        && !$result->coverage['complete'], $label . ' should leave one package unverified');
    foreach ($result->findings as $finding) {
        if ($finding['path'] === $package || 0 === strpos($finding['path'], $package . '/')) {
            expect_reference(!in_array($finding['type'], array('INTEGRITY_MODIFIED', 'INTEGRITY_MISSING', 'INTEGRITY_EXTRA',
                'INTEGRITY_RESTORABLE', 'INTEGRITY_RESTORED', 'RESTORE_FAILED'), true), $label . ' must not compare or restore files');
        }
    }
}

function plugin_manifest(array $files)
{
    return json_encode(array('files' => $files));
}

$work = tempnam(sys_get_temp_dir(), 'facheiro-integrity-reference-');
unlink($work);
mkdir($work, 0700);
$work = realpath($work);
$root = $work . '/wordpress';
$content = $root . '/wp-content';
$trusted = $content . '/plugins/valid';
$suspect = $content . '/plugins/target';
$references = $work . '/references';
$local = array('scandirectory' => $root, 'checksumdir' => $references, 'coverage' => 1, 'dryrun' => 1, 'restore' => 1);
$http = new IntegrityReferenceHttp();

try {
    mkdir($root . '/wp-includes', 0700, true);
    mkdir($trusted, 0700, true);
    mkdir($suspect, 0700, true);
    mkdir($references, 0700);
    file_put_contents($root . '/wp-includes/version.php', "<?php\n\$wp_version = '6.5.2';\n");
    $core = json_encode(array('checksums' => array('wp-includes/version.php' => md5_file($root . '/wp-includes/version.php'))));
    file_put_contents($references . '/core-6.5.2.json', $core);
    $plugin_header = "<?php\n/*\nPlugin Name: Fixture\nVersion: 1.0\n*/\n";
    $numeric_file = 'ordinary text in a numeric filename';
    file_put_contents($trusted . '/main.php', $plugin_header);
    file_put_contents($trusted . '/1', $numeric_file);
    file_put_contents($trusted . '/local.txt', 'local documentation');
    $valid = plugin_manifest(array('main.php' => array('md5' => array(md5('another release build'), md5($plugin_header))),
        '1' => array('md5' => md5($numeric_file))));
    file_put_contents($references . '/plugin-valid-1.0.json', $valid);
    file_put_contents($suspect . '/main.php', $plugin_header);
    file_put_contents($suspect . '/local.txt', 'another local document');
    $target_manifest = $references . '/plugin-target-1.0.json';

    $valid_entries = array('main.php' => array('md5' => md5('different content')), 'missing.txt' => array('md5' => md5('reference text')));
    $corrupt = array(
        'malformed JSON' => '{"files":',
        'file list encoded as a JSON array' => plugin_manifest(array(array('md5' => md5('a valid digest')))),
        'missing MD5' => plugin_manifest($valid_entries + array('other.txt' => array('sha1' => sha1('unused')))),
        'invalid MD5' => plugin_manifest($valid_entries + array('other.txt' => array('md5' => array(md5('valid alternative'), 'broken')))),
        'parent segment in path' => plugin_manifest($valid_entries + array('src/../other.txt' => array('md5' => md5('text')))),
        'absolute path' => plugin_manifest($valid_entries + array('/other.txt' => array('md5' => md5('text')))),
    );
    foreach ($corrupt as $label => $body) {
        file_put_contents($target_manifest, $body);
        $result = scan_references($local, $http);
        expect_rejected_package($result, $suspect, $label);
        expect_reference(2 === $result->exit_code() && 2 === $result->coverage['checked'], $label . ' must leave core and the valid plugin checked');
        expect_reference($result->has_finding('LOW', 'INTEGRITY_EXTRA', $trusted . '/local.txt'), $label . ' must not stop comparison of a valid plugin');
        expect_reference(!$result->has_finding('HIGH', 'INTEGRITY_MODIFIED', $trusted . '/main.php'), 'a digest list accepts a matching alternative');
        expect_reference(3 === $result->coverage['metrics']['hashes_compared']
            && !$result->has_finding('LOW', 'INTEGRITY_EXTRA', $trusted . '/1'), 'a numeric member name in a JSON object names a normal file');
    }

    unlink($target_manifest);
    $result = scan_references($local, $http);
    expect_reference($result->has_finding('INFO', 'INTEGRITY_NO_REFERENCE', $suspect, '/checksumdir \(offline\)/'), 'missing local manifest must identify the offline source');
    expect_reference(1 === $result->coverage['reasons']['offline_reference_missing'], 'coverage must separate missing local manifests');

    $denied_parent = $work . '/denied';
    $denied_references = $denied_parent . '/references';
    mkdir($denied_references, 0700, true);
    $denied_manifest = $denied_references . '/plugin-target-1.0.json';
    file_put_contents($denied_manifest, plugin_manifest($valid_entries));
    try {
        $permission_changed = '/' === DIRECTORY_SEPARATOR && chmod($denied_parent, 0600);
        clearstatcache(true);
        if ($permission_changed && !is_file($denied_manifest)) {
            $result = scan_references(array_replace($local, array('checksumdir' => $denied_references)), $http);
            expect_reference($result->has_finding('ERROR', 'INTEGRITY_NO_REFERENCE', $suspect, '/checksumdir \(offline\)/'),
                'an offline manifest hidden by ancestor permissions must be reported as unreadable');
            expect_reference(isset($result->coverage['reasons']['reference_error'])
                && !isset($result->coverage['reasons']['offline_reference_missing']), 'coverage must distinguish inaccessible offline sources from missing ones');
        } else {
            echo "SKIP  offline ancestor permissions do not prevent reads for this user\n";
        }
    } finally {
        chmod($denied_parent, 0700);
        clearstatcache(true);
    }

    $http->responses = array('/core/checksums/' => array(200, $core), '/plugin-checksums/valid/' => array(200, $valid),
        '/plugin-checksums/target/' => array(404, ''));
    $remote = array('scandirectory' => $root, 'coverage' => 1);
    $result = scan_references($remote, $http);
    expect_reference($result->has_finding('INFO', 'INTEGRITY_NO_REFERENCE', $suspect, '/reference missing from wordpress\.org/'), 'a remote 404 for a plugin is informational and identifies the source');
    expect_reference(1 === $result->coverage['reasons']['remote_reference_missing'], 'coverage must separate remote 404');
    $http->responses['/plugin-checksums/target/'] = array(0, '');
    $result = scan_references($remote, $http);
    expect_reference($result->has_finding('ERROR', 'INTEGRITY_NO_REFERENCE', $suspect, '/could not read reference from wordpress\.org/'), 'transport failure must not look like remote 404 or an invalid manifest');
    expect_reference(1 === $result->coverage['reasons']['reference_error'], 'coverage must distinguish transport failure from remote 404');

    if (class_exists('ZipArchive')) {
        $theme = $content . '/themes/fixture';
        mkdir($theme, 0700, true);
        $style = "/*\nTheme Name: Fixture\nVersion: 1.0\n*/\n";
        file_put_contents($theme . '/style.css', $style);
        $theme_zip = $references . '/theme-fixture-1.0.zip';
        $zip = new ZipArchive();
        expect_reference(true === $zip->open($theme_zip, ZipArchive::CREATE), 'could not create theme fixture archive');
        $zip->addFromString('fixture/style.css', $style);
        $zip->close();
        $result = scan_references($local, $http);
        expect_reference(3 === $result->coverage['checked'], 'a healthy theme archive must be checked');

        $zip = new ZipArchive();
        expect_reference(true === $zip->open($theme_zip), 'could not reopen theme fixture archive');
        $zip->addFromString('fixture/unreadable.txt', 'ordinary archived text');
        $encrypted = method_exists($zip, 'setEncryptionName') && defined('ZipArchive::EM_AES_256')
            && $zip->setEncryptionName('fixture/unreadable.txt', ZipArchive::EM_AES_256, 'test fixture password');
        $zip->close();
        if ($encrypted) {
            expect_rejected_package(scan_references($local, $http), $theme, 'unreadable theme ZIP entry');
        }
        $zip = new ZipArchive();
        expect_reference(true === $zip->open($theme_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE), 'could not replace fixture ZIP');
        $zip->addFromString('fixture/nested/style.css', $style);
        $zip->addFromString('fixture/template.txt', 'ordinary archived text');
        $zip->close();
        $result = scan_references($local, $http);
        expect_rejected_package($result, $theme, 'theme ZIP without a root stylesheet');
        expect_reference(3 === $result->coverage['metrics']['hashes_compared'], 'only core and the valid plugin should be compared when the theme archive is rejected');

        if (method_exists('ZipArchive', 'setExternalAttributesName') && defined('ZipArchive::OPSYS_UNIX')) {
            $zip = new ZipArchive();
            expect_reference(true === $zip->open($theme_zip, ZipArchive::CREATE | ZipArchive::OVERWRITE), 'could not create theme ZIP with a link');
            $zip->addFromString('fixture/style.css', $style);
            $zip->addFromString('fixture/link.txt', 'style.css');
            expect_reference($zip->setExternalAttributesName('fixture/link.txt', ZipArchive::OPSYS_UNIX, 0120777 << 16), 'could not set the fixture link type');
            $zip->close();
            expect_rejected_package(scan_references($local, $http), $theme, 'theme ZIP with a symbolic link');
        }

        file_put_contents($theme_zip, 'ordinary text instead of a theme archive');
        expect_rejected_package(scan_references($local, $http), $theme, 'invalid theme ZIP');
        unlink($theme_zip);
        unlink($theme . '/style.css');
        rmdir($theme);
    } else {
        echo "SKIP  integrity reference ZIP cases (PHP ZIP extension unavailable)\n";
    }

    $mu = $content . '/mu-plugins';
    mkdir($mu . '/nested', 0700, true);
    file_put_contents($mu . '/loader.php', '<?php /* ordinary MU plugin */');
    file_put_contents($mu . '/nested/helper.php', '<?php /* ordinary helper */');
    file_put_contents($content . '/object-cache.php', '<?php /* ordinary drop-in */');
    $result = scan_references($local, $http);
    expect_reference($result->has_finding('INFO', 'INTEGRITY_NO_REFERENCE', $mu . '/loader.php'), 'a top-level MU plugin must disclose missing reference');
    expect_reference($result->has_finding('INFO', 'INTEGRITY_NO_REFERENCE', $content . '/object-cache.php'), 'a known drop-in must disclose missing reference');
    expect_reference(1 === $result->coverage['reasons']['mu_plugins_without_reference']
        && 1 === $result->coverage['reasons']['drop_ins_without_reference'], 'coverage must count MU plugins and drop-ins separately without counting nested helpers');

    unlink($mu . '/loader.php');
    $custom_mu = $content . '/custom-mu';
    mkdir($custom_mu, 0700);
    file_put_contents($custom_mu . '/custom.php', '<?php /* ordinary custom MU plugin */');
    file_put_contents($root . '/wp-config.php', "<?php\ndefine('WP_CONTENT_DIR', __DIR__ . '/wp-content');\ndefine('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . '/custom-mu');\n");
    $result = scan_references($local, $http);
    expect_reference($result->has_finding('INFO', 'INTEGRITY_NO_REFERENCE', $custom_mu . '/custom.php'), 'WPMU_PLUGIN_DIR must resolve a path based on WP_CONTENT_DIR');
    expect_reference(1 === $result->coverage['reasons']['mu_plugins_without_reference'], 'coverage must include custom MU plugins');
    echo "integrity reference checks passed\n";
} finally {
    $paths = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($paths as $path) {
        $path->isDir() ? rmdir($path->getPathname()) : unlink($path->getPathname());
    }
    rmdir($work);
}
