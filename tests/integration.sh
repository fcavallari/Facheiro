#!/usr/bin/env bash
# Start a disposable MariaDB for CLI and optional web resumability checks.
set -euo pipefail
umask 077

repo="$(cd "$(dirname "$0")/.." && pwd)"
# MariaDB 11.4.13, pinned to its official multi-platform image index.
image='mariadb@sha256:d1891ede5a559f1086f55053bb8cc1569b0298338c4d72d71725a7f74f6ba620'
# WordPress 6.8.3, used only to extract core files for the panel fixture.
wordpress_image='wordpress@sha256:30bff39330d1693b0ce13d32fc9b7bb67193064f040b7d60d3494e136fa599d4'

fail() {
    printf 'Database integration: %s\n' "$*" >&2
    exit 1
}

browser=0
case "${1:-}" in
    '') web=0 ;;
    --web) web=1 ;;
    --browser) web=1; browser=1 ;;
    *) fail 'Usage: bash tests/integration.sh [--web|--browser]' ;;
esac
[ "$#" -le 1 ] || fail 'Usage: bash tests/integration.sh [--web|--browser]'

command -v docker >/dev/null || fail 'Docker is required.'
command -v php >/dev/null || fail 'PHP CLI is required.'
php -r 'exit(DIRECTORY_SEPARATOR === "/" ? 0 : 1);' || fail 'Use POSIX PHP CLI (Linux, macOS, or WSL).'
php -r 'exit(function_exists("mysqli_connect") ? 0 : 1);' || fail 'PHP CLI must have mysqli enabled.'
php -r 'exit(function_exists("exec") && function_exists("shell_exec") ? 0 : 1);' \
    || fail 'PHP CLI must allow exec and shell_exec for the CLI and crontab fixture.'

if [ "$web" -eq 1 ]; then
    php -r 'exit(PHP_VERSION_ID >= 70400 && function_exists("curl_init") && function_exists("proc_open") ? 0 : 1);' \
        || fail 'Web integration requires PHP 7.4+ with curl and proc_open.'
    php -r 'exit(extension_loaded("json") && extension_loaded("hash") ? 0 : 1);' \
        || fail 'The pinned WordPress fixture checks for the json and hash extensions. Use a compatible PHP CLI, such as PHP 8.4.'
fi

if [ "$browser" -eq 1 ]; then
    command -v node >/dev/null || fail 'Browser integration requires Node.js.'
    node -e 'require(require.resolve("playwright", {paths: [process.argv[1]]}))' "$repo/tests" \
        || fail 'Install Playwright and its Chromium browser before running --browser.'
fi

# The published port and PHP client must refer to this host.
docker_endpoint="${DOCKER_HOST:-}"
if [ -n "${DOCKER_CONTEXT:-}" ] || [ -z "$docker_endpoint" ]; then
    docker_context="${DOCKER_CONTEXT:-}"
    if [ -z "$docker_context" ]; then
        docker_context="$(docker context show)" || fail 'Could not read the active Docker context.'
    fi
    docker_endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' "$docker_context")" \
        || fail 'Could not read the Docker endpoint.'
fi
case "$docker_endpoint" in
    unix://*) ;;
    *) fail 'Use a local Docker endpoint on a Unix socket.' ;;
esac

# Keep using the endpoint checked above even if the active context changes.
fixture_docker() (
    unset DOCKER_CONTEXT DOCKER_HOST
    command docker --host "$docker_endpoint" "$@"
)

work="$(mktemp -d "${TMPDIR:-/tmp}/facheiro-integration.XXXXXXXX")"
cleanup() {
    local result=$? id_file container
    trap - EXIT
    trap '' HUP INT TERM
    for id_file in "$work/wordpress-id" "$work/container-id"; do
        if [ -s "$id_file" ]; then
            container="$(cat "$id_file")"
            if ! fixture_docker rm --force --volumes "$container" >/dev/null; then
                printf 'Database integration: could not remove fixture container %s and its volumes.\n' "$container" >&2
                if [ "$result" -eq 0 ]; then result=1; fi
            fi
        fi
    done
    if ! rm -rf -- "$work" && [ "$result" -eq 0 ]; then result=1; fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
work="$(cd "$work" && pwd -P)"

password() {
    php -r '
        if (function_exists("random_bytes")) {
            $bytes = random_bytes(24);
        } elseif (function_exists("openssl_random_pseudo_bytes")) {
            $bytes = openssl_random_pseudo_bytes(24, $strong);
            if (!$strong) { exit(1); }
        } else {
            exit(1);
        }
        if (!is_string($bytes) || strlen($bytes) !== 24) { exit(1); }
        echo bin2hex($bytes);'
}
root_password="$(password)" || fail 'Could not create an ephemeral root password.'
reader_password="$(password)" || fail 'Could not create an ephemeral reader password.'
wrong_password="$(password)" || fail 'Could not create an ephemeral incorrect password.'
printf 'MARIADB_ROOT_PASSWORD=%s\nMARIADB_ROOT_HOST=localhost\n' "$root_password" > "$work/mariadb.env"
unset root_password
if [ "$web" -eq 1 ]; then
    panel_password="$(password)" || fail 'Could not create an ephemeral panel database password.'
fi

printf 'Starting the disposable MariaDB fixture.\n'
fixture_docker create --cidfile "$work/container-id" --label dev.facheiro.integration=database \
    --env-file "$work/mariadb.env" --publish '127.0.0.1::3306' \
    --health-cmd 'healthcheck.sh --connect --innodb_initialized' \
    --health-interval 1s --health-timeout 3s --health-retries 60 "$image" >/dev/null
container="$(cat "$work/container-id")"
fixture_docker start "$container" >/dev/null
health=''
for ((attempt = 0; attempt < 60; attempt++)); do
    health="$(fixture_docker inspect --format '{{.State.Status}}/{{.State.Health.Status}}' "$container")"
    case "$health" in
        running/healthy) break ;;
        running/starting) sleep 1 ;;
        *) fail "MariaDB did not become ready ($health)." ;;
    esac
done
[ "$health" = 'running/healthy' ] || fail 'MariaDB did not become ready within 60 seconds.'

address="$(fixture_docker port "$container" 3306/tcp)"
port="${address#127.0.0.1:}"
if [ "$port" = "$address" ] || [[ ! "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    fail 'Docker did not report a loopback-only TCP port for MariaDB.'
fi

{
    cat "$repo/tests/fixtures/mariadb.sql"
    printf "CREATE USER 'fixture_reader'@'%%' IDENTIFIED BY '%s';\n" "$reader_password"
    printf "GRANT SELECT ON fixture_single.* TO 'fixture_reader'@'%%';\n"
    printf "GRANT SELECT ON fixture_network.* TO 'fixture_reader'@'%%';\n"
    if [ "$web" -eq 1 ]; then
        printf 'CREATE DATABASE fixture_panel CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n'
        printf "CREATE USER 'fixture_panel'@'%%' IDENTIFIED BY '%s';\n" "$panel_password"
        printf "GRANT ALL ON fixture_panel.* TO 'fixture_panel'@'%%';\n"
    fi
} | fixture_docker exec -i "$container" sh -ec '
    export MYSQL_PWD="$MARIADB_ROOT_PASSWORD"
    exec mariadb --protocol=socket --user=root
'

make_root() {
    local root="$1" database="$2" db_password="$3" prefix="$4"
    mkdir -p "$root/wp-includes" "$root/wp-admin" "$root/wp-content/plugins" "$root/wp-content/themes"
    cat > "$root/wp-includes/version.php" <<'WP_VERSION'
<?php
$wp_version = '6.5.2';
WP_VERSION
    printf '<?php\n// Ordinary PHP file with a modification time near the fixture log traffic.\n' \
        > "$root/wp-admin/fixture-correlate.php"
    cat > "$root/wp-config.php" <<EOF
<?php
define('DB_NAME', '$database');
define('DB_USER', 'fixture_reader');
define('DB_PASSWORD', '$db_password');
define('DB_HOST', '127.0.0.1:$port');
\$table_prefix = '$prefix';
EOF
    if [ "$database" = fixture_network ]; then
        printf "define('MULTISITE', true);\n" >> "$root/wp-config.php"
    fi
    TZ=UTC touch -t 202401010000.00 "$root/wp-includes/version.php" "$root/wp-config.php"
    TZ=UTC touch -t 202610121010.00 "$root/wp-admin/fixture-correlate.php"
}

make_root "$work/single" fixture_single "$reader_password" fixture_
make_root "$work/network" fixture_network "$reader_password" fixture_
make_root "$work/bad-password" fixture_single "$wrong_password" fixture_
make_root "$work/bad-prefix" fixture_single "$reader_password" absent_
unset reader_password wrong_password

mkdir "$work/checksums" "$work/bin"
php -r '
    $files = array("wp-includes/version.php", "wp-admin/fixture-correlate.php");
    $checksums = array();
    foreach ($files as $file) {
        $checksums[$file] = md5_file($argv[1] . "/" . $file);
    }
    echo json_encode(array("checksums" => $checksums)), PHP_EOL;
' "$work/single" > "$work/checksums/core-6.5.2.json"
cat > "$work/bin/crontab" <<'SHIM'
#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = '-l' ] || exit 1
printf '# Empty integration fixture crontab\n'
SHIM
chmod 700 "$work/bin/crontab"
export PATH="$work/bin:$PATH"

# Split the ordinary login requests across a checkpoint at line 1000.
php -r '
    $login = "192.0.2.40 - - [12/Oct/2026:10:10:00 +0000] \"POST /wp-login.php HTTP/1.1\" 302 0 \"-\" \"fixture\"\n";
    $get = "192.0.2.41 - - [12/Oct/2026:10:10:00 +0000] \"GET / HTTP/1.1\" 200 10 \"-\" \"fixture\"\n";
    echo str_repeat($login, 25), str_repeat($get, 1050), str_repeat($login, 25);
' > "$work/access.log"

printf 'Running the database integration assertions.\n'
php "$repo/tests/database-integration.php" "$work/single" "$work/network" "$work/bad-password" "$work/bad-prefix" \
    "$work/access.log" "$work/checksums"
for root in single network; do
    printf 'Checking database and log continuation for the %s fixture.\n' "$root"
    args=(--coverage "--checksum-dir=$work/checksums" --require-database --require-continuation=logs)
    if [ "$root" = network ]; then args+=(--require-continuation=sites); fi
    php "$repo/tests/chunking.php" "$work/$root" "$work/access.log" "${args[@]}"
done

if [ "$web" -eq 1 ]; then
    # Build the panel from actual WordPress core. The extraction container is
    # never started and shares the same cleanup path as the database fixture.
    printf 'Preparing disposable WordPress files for the panel.\n'
    fixture_docker create --cidfile "$work/wordpress-id" "$wordpress_image" >/dev/null
    mkdir "$work/panel"
    fixture_docker cp "$(cat "$work/wordpress-id"):/usr/src/wordpress/." "$work/panel"
    cp "$work/single/wp-admin/fixture-correlate.php" "$work/panel/wp-admin/fixture-correlate.php"
    TZ=UTC touch -t 202610121010.00 "$work/panel/wp-admin/fixture-correlate.php"
    cat > "$work/panel/wp-config.php" <<EOF
<?php
define('DB_NAME', 'fixture_panel');
define('DB_USER', 'fixture_panel');
define('DB_PASSWORD', '$panel_password');
define('DB_HOST', '127.0.0.1:$port');
define('DB_CHARSET', 'utf8mb4');
define('DISABLE_WP_CRON', true);
define('WP_HTTP_BLOCK_EXTERNAL', true);
define('AUTOMATIC_UPDATER_DISABLED', true);
\$table_prefix = 'fixture_';
if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}
require ABSPATH . 'wp-settings.php';
EOF
    unset panel_password

    # Install the distribution files without a checkout or test helpers
    # inside either scanned WordPress root.
    php -r '
        $repo = $argv[1];
        $files = array_keys(json_decode(file_get_contents($repo . "/checksums.json"), true)["files"]);
        foreach (array_slice($argv, 2) as $root) {
            $plugin = $root . "/wp-content/plugins/facheiro";
            foreach ($files as $file) {
                $target = $plugin . "/" . $file;
                if (!is_dir(dirname($target)) && !mkdir(dirname($target), 0700, true)) {
                    exit(1);
                }
                if (!copy($repo . "/" . $file, $target)) {
                    exit(1);
                }
            }
            if (!copy($repo . "/checksums.json", $plugin . "/checksums.json")) {
                exit(1);
            }
        }
    ' "$repo" "$work/panel" "$work/network"

    export FACHEIRO_INTEGRATION_WORK="$work"
    export FACHEIRO_INTEGRATION_BROWSER="$browser"
    php "$repo/tests/panel-integration.php" "$work/panel" "$work/access.log"
    php "$repo/tests/recovery-integration.php" "$work/network" "$work/access.log"
fi
