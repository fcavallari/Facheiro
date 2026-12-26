<?php
// The fixture serves the real recovery entry and never reaches WordPress.org.
namespace Facheiro\Recovery {

    function microtime($as_float = false)
    {
        static $checks = 0;
        if (empty($_SERVER['HTTP_X_FACHEIRO_FIXTURE_RESUME'])) {
            return 0.0;
        }
        // Set the deadline and allow the first step-loop iteration. The
        // second iteration yields and saves the job, regardless of wall time.
        return ++$checks <= 2 ? 0.0 : 20.0;
    }

    function sys_get_temp_dir()
    {
        $root = $_SERVER['DOCUMENT_ROOT'];
        return dirname($root) . '/recovery-state-' . basename($root);
    }
}

namespace Facheiro\Engine {

    function microtime($as_float = false)
    {
        // The database iterator yields after a row and the log reader yields
        // after its first 1,000 lines, leaving real continuation cursors.
        return empty($_SERVER['HTTP_X_FACHEIRO_FIXTURE_RESUME']) ? 0.0 : 20.0;
    }

    // Let the adapter build its ordinary cURL handle, but answer from the
    // fixture without ever executing the real network request.
    function recovery_fixture_response($handle)
    {
        $url = \curl_getinfo($handle, CURLINFO_EFFECTIVE_URL);
        if ('https://api.wordpress.org/core/checksums/1.0/?version=6.5.2&locale=en_US' === $url) {
            $body = file_get_contents(dirname($_SERVER['DOCUMENT_ROOT']) . '/checksums/core-6.5.2.json');
            if (false !== $body && '' !== $body) {
                return array(200, $body);
            }
            throw new \RuntimeException('The offline core reference fixture is missing.');
        }
        if (0 === strpos($url, 'https://downloads.wordpress.org/plugin-checksums/facheiro/')) {
            // The fixture exercises the recovery self-check's bundled fallback.
            return array(404, '');
        }
        throw new \RuntimeException('Unexpected outbound recovery fixture request: ' . $url);
    }

    function curl_exec($handle)
    {
        return recovery_fixture_response($handle)[1];
    }

    function curl_getinfo($handle, $option)
    {
        if (CURLINFO_HTTP_CODE !== $option) {
            throw new \RuntimeException('Unexpected cURL info request in the recovery fixture.');
        }
        return recovery_fixture_response($handle)[0];
    }

}

namespace {

    $entry = '/wp-content/plugins/facheiro/recovery.php';
    if ($entry !== parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH)) {
        http_response_code(404);
        return;
    }
    $_SERVER['SCRIPT_FILENAME'] = $_SERVER['DOCUMENT_ROOT'] . $entry;
    $_SERVER['SCRIPT_NAME'] = $entry;
    require $_SERVER['SCRIPT_FILENAME'];
}
