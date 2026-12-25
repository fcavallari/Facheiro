<?php
// Check path resolution and publication with inert files only.
require_once dirname(__DIR__) . '/includes/engine/load.php';

use Facheiro\Engine\Context;
use Facheiro\Engine\Quarantine;
use Facheiro\Engine\TextReporter;
use function Facheiro\Engine\mutation_target;
use function Facheiro\Engine\quarantine_roots;
use function Facheiro\Engine\write_cleaned_file;

function expect_path($condition, $message)
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$work = tempnam(sys_get_temp_dir(), 'facheiro-quarantine-paths-');
unlink($work);
mkdir($work, 0700);
$work = realpath($work);

try {
    if ('/' === DIRECTORY_SEPARATOR) {
        $literal = $work . '/literal\\directory';
        $nested = $work . '/literal/directory';
        mkdir($literal);
        mkdir($nested, 0700, true);
        $contents = 'identical ordinary text';
        foreach (array($literal, $nested) as $directory) {
            $path = $directory . '/fixture.txt';
            file_put_contents($path, $contents);
        }
        list($target, $error) = mutation_target($literal . '/fixture.txt', array($work), false);
        expect_path(null === $error && $literal . '/fixture.txt' === $target,
            'a POSIX backslash is a literal filename character and must not select its nested lookalike');
    }

    $site = $work . '/wordpress';
    $subdir = $site . '/wp-admin/scan';
    $content = $work . '/published-content';
    mkdir($subdir, 0700, true);
    mkdir($site . '/wp-includes');
    file_put_contents($site . '/wp-includes/version.php', "<?php\n\$wp_version = '6.5.2';\n");
    mkdir($content . '/plugins', 0700, true);
    if (function_exists('symlink') && @symlink($content, $site . '/wp-content')) {
        $evidence = $content . '/prospective-evidence';
        $ctx = new Context(array('scandirectory' => $subdir, 'quarantinedir' => $evidence), new TextReporter());
        list($destination, $error) = Quarantine::destination($ctx, quarantine_roots($ctx, $subdir));
        expect_path(null === $destination && is_string($error) && false !== strpos($error, 'protected scan directory'),
            'scanning a WordPress subdirectory must still protect externally linked wp-content');
        expect_path(!file_exists($evidence), 'validating a quarantine destination must not create evidence');
    } else {
        echo "SKIP  linked-content quarantine (symbolic links unavailable)\n";
    }

    $protected = $work . '/PrOtEcTeD';
    $alias = $work . '/protected';
    mkdir($protected);
    $real_stat = stat($protected);
    $alias_stat = @stat($alias);
    if (false !== $alias_stat && $alias_stat['dev'] === $real_stat['dev'] && $alias_stat['ino'] === $real_stat['ino']) {
        $evidence = $alias . '/prospective-evidence';
        $ctx = new Context(array('quarantinedir' => $evidence), new TextReporter());
        list($destination, $error) = Quarantine::destination($ctx, array($protected));
        expect_path(null === $destination && is_string($error) && false !== strpos($error, 'protected scan directory'),
            'a case variant resolving to the protected directory must not be accepted');
        expect_path(!file_exists($evidence), 'validating a case variant must not create evidence');
    } else {
        echo "SKIP  case alias quarantine (case-sensitive filesystem)\n";
    }

    $existing = $work . '/existing.txt';
    $absent = $work . '/absent.txt';
    file_put_contents($existing, 'competing file contents');
    $link_probe = $work . '/hardlink-probe';
    if (function_exists('link') && @link($existing, $link_probe)) {
        unlink($link_probe);
        expect_path(false === write_cleaned_file($existing, 'restored fixture', null)
            && 'competing file contents' === file_get_contents($existing), 'missing-file publication must not replace an existing file');
        expect_path(true === write_cleaned_file($absent, 'restored fixture', null)
            && 'restored fixture' === file_get_contents($absent), 'missing-file publication must create the verified contents');
    } else {
        echo "SKIP  missing-file publication (hard links unavailable)\n";
    }
    echo "quarantine path checks passed\n";
} finally {
    $entries = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($entries as $entry) {
        if ($entry->isDir() && !$entry->isLink()) {
            rmdir($entry->getPathname());
        } else {
            unlink($entry->getPathname());
        }
    }
    rmdir($work);
}
