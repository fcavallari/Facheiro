<?php
namespace Facheiro\Engine;

// phpcs:disable WordPress.WP.AlternativeFunctions -- the engine also runs without WordPress and checks its local filesystem operations.

final class Quarantine
{
    public static function destination(Context $ctx, array $protected_roots)
    {
        return self::validate_base($ctx->get('quarantinedir', sys_get_temp_dir()), $protected_roots);
    }

    public static function preserve($base, $source, $expected_sha256, array $protected_roots)
    {
        if (!is_string($expected_sha256) || 1 !== preg_match('/^[a-f0-9]{64}$/iD', $expected_sha256)) {
            return array(null, 'The original SHA-256 is unavailable. Read the original file again before quarantining it.');
        }
        list($directory, $error) = self::validate_base($base, $protected_roots);
        if (null !== $error) {
            return array(null, $error);
        }
        if (!self::same_path($directory, $base)) {
            return array(null, 'The quarantine destination changed. Start a new scan with a stable quarantine directory.');
        }

        if (!is_file($source) || is_link($source)) {
            return array(null, 'The original is not a regular file or is a symbolic link. Review it before continuing.');
        }
        $original = @fopen($source, 'rb');
        if (false === $original) {
            return array(null, 'Could not open the original file to preserve it. Check its read permissions.');
        }

        try {
            $stat = @fstat($original);
            if (false === $stat || 0100000 !== ($stat['mode'] & 0170000) || !self::same_entry($source, $stat)) {
                return array(null, 'The original is not a regular file. Review it before continuing.');
            }
            if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
                return array(null, 'Could not create the quarantine directory. Check its parent directory permissions.');
            }
            list($checked, $error) = self::validate_base($directory, $protected_roots);
            if (null !== $error) {
                return array(null, $error);
            }
            if (!self::same_path($directory, $checked) || !self::same_path($directory, @realpath($directory))) {
                return array(null, 'The quarantine destination changed during creation. Choose a stable directory and try again.');
            }
            return self::store($directory, $original, strtolower($expected_sha256), $protected_roots);
        } finally {
            fclose($original);
        }
    }

    private static function validate_base($path, array $protected_roots)
    {
        $resolved = self::prospective_path($path);
        if (null === $resolved) {
            return array(null, 'Invalid quarantine directory. Choose a local directory with a resolvable path.');
        }
        list($directory, $ancestor) = $resolved;
        $ancestors = self::ancestor_identities($ancestor);
        foreach ($protected_roots as $root) {
            $real = is_string($root) && '' !== $root ? @realpath($root) : false;
            if (false === $real || !is_dir($real)) {
                return array(null, 'A protected scan directory could not be resolved. Check the scan paths before quarantining files.');
            }
            $identity = self::directory_identity($real);
            $root = rtrim(self::path_slashes($real), '/');
            $candidate = rtrim($directory, '/');
            if ('\\' === DIRECTORY_SEPARATOR) {
                $root = strtolower($root);
                $candidate = strtolower($candidate);
            }
            if ($candidate === $root || 0 === strpos($candidate . '/', $root . '/')
                || (null !== $identity && isset($ancestors[$identity]))) {
                return array(null, 'The quarantine directory is inside a protected scan directory. Choose a location outside the scan roots.');
            }
        }
        if (!self::searchable($ancestor) || !is_writable($ancestor)) {
            return array(null, 'The quarantine directory or its nearest existing parent is not writable. Choose another location or fix its permissions.');
        }
        return array($directory, null);
    }

    // realpath() does not always normalize case on a case-insensitive
    // volume. Check the existing ancestor chain by filesystem identity too.
    private static function ancestor_identities($directory)
    {
        $identities = array();
        while (true) {
            $identity = self::directory_identity($directory);
            if (null !== $identity) {
                $identities[$identity] = true;
            }
            $parent = self::path_slashes(dirname($directory));
            if (self::same_path($directory, $parent) || null === self::absolute_parts($parent)) {
                return ($identities);
            }
            $directory = $parent;
        }
    }

    private static function directory_identity($directory)
    {
        $stat = @stat($directory);
        if (false === $stat || 0 === $stat['ino'] || 0 === $stat['dev']) {
            return (null);
        }
        return ($stat['dev'] . ':' . $stat['ino']);
    }

    // Resolve links and dot segments as the filesystem would. Keep only the
    // suffix that still needs creation, and never treat a broken link as absent.
    private static function prospective_path($path)
    {
        if (!is_string($path) || '' === trim($path) || preg_match('/[\x00-\x1f\x7f]/', $path)
            || false !== strpos($path, '://')) {
            return (null);
        }

        $path = self::path_slashes($path);
        $parts = self::absolute_parts($path);
        if (null === $parts) {
            $cwd = getcwd();
            if (false === $cwd || ('\\' === DIRECTORY_SEPARATOR && 1 === preg_match('/^(?:[a-z]:|\/)/i', $path))) {
                return (null);
            }
            $parts = self::absolute_parts(self::join(self::path_slashes($cwd), $path));
        }
        if (null === $parts) {
            return (null);
        }

        clearstatcache(true);
        list($ancestor, $suffix) = $parts;
        $missing = array();
        foreach (explode('/', $suffix) as $part) {
            if ('' === $part || '.' === $part) {
                continue;
            }
            if ('..' === $part) {
                if (array() !== $missing) {
                    array_pop($missing);
                } else {
                    $parent = @realpath(self::join($ancestor, '..'));
                    if (false === $parent) {
                        return (null);
                    }
                    $ancestor = self::path_slashes($parent);
                }
                continue;
            }
            if ('\\' === DIRECTORY_SEPARATOR && (rtrim($part, " .") !== $part || preg_match('/[<>:"|?*]/', $part))) {
                return (null);
            }
            if (array() !== $missing) {
                $missing[] = $part;
                continue;
            }

            $next = self::join($ancestor, $part);
            $real = @realpath($next);
            if (false === $real) {
                if (is_link($next) || file_exists($next) || !self::searchable($ancestor)) {
                    return (null);
                }
                $missing[] = $part;
            } elseif (!is_dir($real)) {
                return (null);
            } else {
                $ancestor = self::path_slashes($real);
            }
        }

        return array(array() === $missing ? $ancestor : self::join($ancestor, implode('/', $missing)), $ancestor);
    }

    private static function absolute_parts($path)
    {
        if ('\\' === DIRECTORY_SEPARATOR) {
            return 1 === preg_match('~^([a-z]:/|//[^/]+/[^/]+/?)/*(.*)$~iD', $path, $parts) ? array($parts[1], $parts[2]) : null;
        }
        return '/' === substr($path, 0, 1) ? array('/', ltrim($path, '/')) : null;
    }

    private static function path_slashes($path)
    {
        return '\\' === DIRECTORY_SEPARATOR ? str_replace('\\', '/', $path) : $path;
    }

    private static function same_path($expected, $actual)
    {
        if (!is_string($actual)) {
            return (false);
        }
        $actual = self::path_slashes($actual);
        return '\\' === DIRECTORY_SEPARATOR ? 0 === strcasecmp($expected, $actual) : $expected === $actual;
    }

    private static function join($base, $path)
    {
        return rtrim($base, '/') . '/' . $path;
    }

    private static function searchable($directory)
    {
        return is_dir($directory) && ('\\' === DIRECTORY_SEPARATOR ? is_readable($directory) : is_executable($directory));
    }

    private static function store($base, $original, $expected, array $protected_roots)
    {
        $dir = null;
        for ($attempt = 0; $attempt < 5; $attempt++) {
            $random = self::random_bytes();
            if (null === $random) {
                return array(null, 'No secure random source is available to name the quarantine directory. Enable OpenSSL or use a host with a secure random source.');
            }
            $candidate = self::join($base, 'facheiro-quarantine-' . bin2hex($random));
            if (@mkdir($candidate, 0700)) {
                $dir = $candidate;
                break;
            }
        }
        if (null === $dir) {
            return array(null, 'Could not reserve a private quarantine directory. Check the destination permissions and free space.');
        }

        $path = self::join($dir, 'original.quarantine');
        $dir_stat = @lstat($dir);
        $file_stat = false;
        $file = false;
        $complete = false;
        try {
            list($checked, $error) = self::validate_base($dir, $protected_roots);
            if (null !== $error) {
                return array(null, $error);
            }
            if (!self::same_path($dir, $checked) || !self::same_path($dir, @realpath($dir))
                || !self::same_entry($dir, $dir_stat) || !self::private_mode($dir, 0700)) {
                return array(null, 'Could not secure the private quarantine directory. Check its path and filesystem permissions.');
            }

            $file = @fopen($path, 'x+b');
            if (false === $file) {
                return array(null, 'Could not create the evidence file without overwriting another file. Check the destination and try again.');
            }
            $file_stat = @fstat($file);
            if (false === $file_stat) {
                $file_stat = @lstat($path);
                return array(null, 'Could not inspect the newly created evidence file. Check the destination filesystem.');
            }
            if (!self::same_entry($path, $file_stat) || !self::private_mode($path, 0600)) {
                return array(null, 'Could not restrict access to the evidence file. Check the filesystem permissions.');
            }

            $copied = @stream_copy_to_stream($original, $file);
            if (false === $copied || false !== @fgetc($original) || !feof($original)
                || !@fflush($file) || !@rewind($file)) {
                return array(null, 'Could not copy and flush the evidence file. Check the original file, destination permissions and free space.');
            }
            $hash = hash_init('sha256');
            $hashed = @hash_update_stream($hash, $file);
            if ($hashed !== $copied || !hash_equals($expected, hash_final($hash))) {
                return array(null, 'The quarantined copy did not match the original SHA-256. The original may have changed. Run the scan again.');
            }
            $closed = @fclose($file);
            $file = false;
            if (!$closed || !self::same_path($dir, @realpath($dir)) || !self::same_entry($dir, $dir_stat) || !self::same_entry($path, $file_stat)) {
                return array(null, 'Could not finalize the verified evidence file. Check that the quarantine destination is stable.');
            }
            $complete = true;
            return array($path, null);
        } finally {
            if (false !== $file) {
                fclose($file);
            }
            if (!$complete && self::same_path($dir, @realpath($dir)) && self::same_entry($dir, $dir_stat)) {
                if (self::same_entry($path, $file_stat)) {
                    @unlink($path);
                }
                @rmdir($dir);
            }
        }
    }

    private static function private_mode($path, $mode)
    {
        if (!@chmod($path, $mode)) {
            return (false);
        }
        clearstatcache(true, $path);
        $actual = @fileperms($path);
        return false !== $actual && $mode === ($actual & 0777);
    }

    private static function same_entry($path, $expected)
    {
        if (false === $expected) {
            return (false);
        }
        clearstatcache(true, $path);
        $actual = @lstat($path);
        return false !== $actual && $expected['dev'] === $actual['dev'] && $expected['ino'] === $actual['ino']
            && ($expected['mode'] & 0170000) === ($actual['mode'] & 0170000);
    }

    private static function random_bytes()
    {
        if (function_exists('random_bytes')) {
            try {
                return random_bytes(16);
            } catch (\Exception $ignored) {
                // Try the PHP 5.6 sources below.
            }
        }
        if (function_exists('openssl_random_pseudo_bytes')) {
            $bytes = openssl_random_pseudo_bytes(16, $strong);
            if (true === $strong && is_string($bytes) && 16 === strlen($bytes)) {
                return ($bytes);
            }
        }
        if ('/' === DIRECTORY_SEPARATOR && is_readable('/dev/urandom')) {
            $bytes = @file_get_contents('/dev/urandom', false, null, 0, 16);
            if (is_string($bytes) && 16 === strlen($bytes)) {
                return ($bytes);
            }
        }
        return (null);
    }
}
