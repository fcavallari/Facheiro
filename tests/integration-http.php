<?php
// Loopback PHP server and cookie-aware HTTP client for the web integration tests.
final class IntegrationHttp
{
    private $process;
    private $lifetime;
    private $log;
    private $curl;
    private $url;

    public function __construct($docroot, $router = null)
    {
        $this->log = tempnam(dirname($docroot), 'facheiro-http-');
        if (false === $this->log) {
            throw new RuntimeException('Could not create the PHP server log.');
        }
        $server = escapeshellarg(PHP_BINARY) . ' -S 127.0.0.1:0 -t ' . escapeshellarg($docroot);
        if (null !== $router) {
            $server .= ' ' . escapeshellarg($router);
        }
        // The wrapper stops its one server as soon as the test closes the
        // lifetime pipe, including when the PHP driver is interrupted.
        $command = 'unset PHP_CLI_SERVER_WORKERS; ' . $server . ' </dev/null &
server=$!
cleanup() {
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
}
trap cleanup EXIT
trap "exit 143" TERM
trap "exit 130" INT
cat >/dev/null';
        $this->process = proc_open($command, array(
            0 => array('pipe', 'r'),
            1 => array('file', $this->log, 'a'),
            2 => array('file', $this->log, 'a'),
        ), $pipes, $docroot);
        $this->lifetime = $pipes[0] ?? null;
        $deadline = microtime(true) + 5;
        while (is_resource($this->process) && proc_get_status($this->process)['running'] && microtime(true) < $deadline) {
            if (preg_match('~\(http://127\.0\.0\.1:([0-9]+)\) started~', file_get_contents($this->log), $match)) {
                $this->url = 'http://127.0.0.1:' . $match[1];
                $this->curl = curl_init();
                curl_setopt_array($this->curl, array(
                    CURLOPT_COOKIEFILE => '',
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_TIMEOUT => 30,
                    CURLOPT_PROXY => '',
                ));
                return;
            }
            usleep(20000);
        }
        $log = file_get_contents($this->log);
        $this->close();
        throw new RuntimeException('PHP fixture server did not start. ' . $log);
    }

    public function base_url()
    {
        return $this->url;
    }

    public function request($path, $form = null, array $headers = array())
    {
        curl_setopt_array($this->curl, array(
            CURLOPT_URL => $this->url . $path,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADER => true,
        ));
        if (null === $form) {
            curl_setopt($this->curl, CURLOPT_HTTPGET, true);
        } else {
            curl_setopt($this->curl, CURLOPT_POSTFIELDS, http_build_query($form));
        }
        $response = curl_exec($this->curl);
        if (false === $response) {
            throw new RuntimeException('Fixture request failed for ' . $path . ': ' . curl_error($this->curl));
        }
        $size = curl_getinfo($this->curl, CURLINFO_HEADER_SIZE);
        return array(
            'status' => curl_getinfo($this->curl, CURLINFO_RESPONSE_CODE),
            'body' => substr($response, $size),
            'headers' => substr($response, 0, $size),
        );
    }

    public function close()
    {
        $this->curl = null;
        if (is_resource($this->lifetime)) {
            fclose($this->lifetime);
        }
        if (is_resource($this->process)) {
            proc_close($this->process);
        }
        if ($this->log && is_file($this->log)) {
            unlink($this->log);
        }
        $this->process = null;
        $this->log = null;
    }

    public function __destruct()
    {
        $this->close();
    }
}

// Refuse to bootstrap WordPress or create a recovery key outside the
// disposable roots built by integration.sh.
function integration_fixture($root, $log, $site)
{
    $path = getenv('FACHEIRO_INTEGRATION_WORK');
    $work = false !== $path && '' !== $path ? realpath($path) : false;
    $marker = false !== $work ? $work . '/container-id' : '';
    if (false === $work || !is_file($marker) || !preg_match('/^[0-9a-f]{64}$/D', trim(file_get_contents($marker)))
        || realpath($root) !== $work . '/' . $site || realpath($log) !== $work . '/access.log') {
        throw new RuntimeException('Run this test through bash tests/integration.sh --web with its disposable fixture.');
    }
    return array($work . '/' . $site, $work . '/access.log');
}

// Keep generated credentials off the command line and reuse the live server
// and database from the HTTP test.
function integration_browser($script, array $fixture)
{
    $input = json_encode($fixture);
    if (false === $input) {
        throw new RuntimeException('Could not encode the browser fixture.');
    }
    $process = proc_open('exec node ' . escapeshellarg(__DIR__ . '/' . $script), array(
        0 => array('pipe', 'r'),
        1 => STDOUT,
        2 => STDERR,
    ), $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('Could not start ' . $script . '.');
    }
    $written = fwrite($pipes[0], $input);
    fclose($pipes[0]);
    $status = proc_close($process);
    if (strlen($input) !== $written || 0 !== $status) {
        throw new RuntimeException($script . ' did not pass.');
    }
}
