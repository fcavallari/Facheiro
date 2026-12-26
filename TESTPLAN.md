# Facheiro local test plan

Covers what couldn't be verified from the development environment (live wordpress.org API access) plus the new timestamp heuristics. Run from the repo checkout; paste back the outputs marked **PASTE**.

**Prerequisites:** PHP CLI 5.6+ (`php -v`), `curl`, `unzip`, outbound HTTPS to wordpress.org. No database or web server needed — every scanner works on files on disk.

**Setup — disposable WordPress tree** (used by parts B and C; skip if you'd rather point at a copy of a real site):

```sh
mkdir -p /tmp/ew && cd /tmp/ew
curl -L -o wp.zip https://wordpress.org/latest.zip && unzip -q wp.zip
# unzip preserves the release's file mtimes; normalize so part C starts deterministic:
find /tmp/ew/wordpress -exec touch {} +
```

`WP=/tmp/ew/wordpress` below (or your site's root). `EW=php /path/to/facheiro/bin/facheiro.php` (the standalone CLI inside the plugin folder; section F covers the plugin and WP-CLI).

---

## A. Quick regressions (no WordPress needed)

**A1.** `php -l` on every PHP file (`for f in $(git ls-files '*.php'); do php -l $f; done`) → only `No syntax errors detected`. `tests/regress.sh` → `failed=0`.

**A2.** `$EW help=1` → usage screen listing scandirectory, allfiles, dryrun, scancron, scanlog, scanintegrity, checksumdir, contentdir, plugindir, locale, scantimes, help.

**A3. Cleanup engine.**

```sh
mkdir -p /tmp/ew/site && cat > /tmp/ew/site/ndsw.js <<'EOF'
var legit=1;
if(ndsw===undefined){(function(){var a = parseInt(f(q.a)) / 0x1 + parseInt(f(q.b)) / 0x2 + 0;function A(){return 1;}return A();}};
console.log(legit);
EOF
$EW scandirectory=/tmp/ew/site dryrun=1
$EW scandirectory=/tmp/ew/site
cat /tmp/ew/site/ndsw.js
```

Expect: `HIGH,MALWARE_FOUND,...,javascript_ndsw (dry run: file not modified)`, then `HIGH,MALWARE_CLEANED,...`, and the file keeps only the `var legit` and `console.log` lines.

Cleanup must never take legitimate code or follow a link (covered by `tests/regress.sh`, "cleanup: …"): a one-line minified file with its own `if(typeof jQuery==="undefined")` guard and a `wqpq` injection appended keeps everything before the injection; a file injected twice keeps the code between the two injections; a symbolic link to an infected file is reported (dry run included) `MALWARE_FOUND ... (symbolic link to ...: never modified, clean the file it points to)` and stays a link. As root (`sudo`, or a container): clean an infected file owned by the web user with mode 0640 and check that owner, group and mode are unchanged afterwards (`stat`), so the web server can still read it.

**A4. Log scanner.**

```sh
cat > /tmp/ew/access.log <<'EOF'
203.0.113.5 - - [20/Sep/2026:10:05:01 +0000] "POST /wp-content/uploads/2026/09/wp-cache.php HTTP/1.1" 200 312 "-" "python-requests/2.31"
192.0.2.44 - - [20/Sep/2026:10:08:30 +0000] "GET /.env HTTP/1.1" 404 210 "-" "Mozilla/5.0"
192.0.2.44 - - [20/Sep/2026:10:09:00 +0000] "GET /?q=eval(base64_decode($_POST[1])) HTTP/1.1" 200 100 "-" "Mozilla/5.0"
EOF
$EW scanlog=/tmp/ew/access.log
```

Expect: `HIGH,LOG_IOC,...access.uploads.php...`, two `MEDIUM,LOG_IOC` lines (env probe, code injection), example lines indented, and a top-source-IP list.

**A5. Blocked checks are ERROR findings, not silent passes.**

```sh
php -d disable_functions=shell_exec bin/facheiro.php scancron=1; echo "exit=$?"
$EW scancron=1; echo "exit=$?"
mkdir -p /tmp/ew/logs && ln -sf /nonexistent/access.log.1.gz /tmp/ew/logs/access.log.1.gz && cp /tmp/ew/access.log /tmp/ew/logs/
$EW scanlog=/tmp/ew/logs; echo "exit=$?"
mkdir -p /tmp/ew/big && head -c 2200000 /dev/zero | tr '\0' a > /tmp/ew/big/bundle.js && printf '<?php echo 1;\n' > /tmp/ew/big/locked.php && chmod 000 /tmp/ew/big/locked.php
$EW dryrun=1 scandirectory=/tmp/ew/big; echo "exit=$?"
```

Expect: the first command prints `ERROR,CRONTAB_UNAVAILABLE,crontab,crontab NOT checked: shell_exec is not available...` and exits 2. The second prints `No crontab for the current user.` (exit 0) when the user has none, the usual `CRONTAB_IOC` lines when it has malicious entries, or `CRONTAB_UNAVAILABLE` with the `crontab -l` error if the binary is missing. The directory log scan prints `ERROR,LOG_UNREADABLE,/tmp/ew/logs/access.log.1.gz,log NOT scanned: cannot open it (permissions?)` alongside the A4 findings (on a host without zlib a real `.gz` reports `compressed log NOT scanned: PHP zlib extension not available`); the exit code is 3 because of the HIGH log IoC. The signature scan of `/tmp/ew/big` prints `INFO,FILE_TOO_LARGE,/tmp/ew/big/bundle.js,larger than the 2 MB signature scan limit (2200000 bytes): NOT checked for malware signatures` and `ERROR,FILE_UNREADABLE,/tmp/ew/big/locked.php,cannot open the file: NOT checked for malware signatures`, and exits 2 (as root, `chmod 000` does not stop reads, so `locked.php` is scanned and only the INFO line appears; that run exits 0).

**A5b. "Clean" means "looked"** (all covered by `tests/regress.sh`, which also proves each case fails on the code before the fix when run against an older checkout):

- Tool beside the site: `bin/` and `includes/engine/` copied into a folder that also holds the site (`home/bin`, `home/includes`, `home/public_html`) → `Error: ... is inside the folder Facheiro runs from ... nothing would be checked`, exit 1, also when the scan directory defaults to that folder. Moved into `home/facheiro/`, the same scan finds the planted file (exit 3).
- Linked folders: `wp-content/uploads` as a symbolic link to a folder outside the root that holds a PHP file and an `ndsw` injection, plus links back to the site root, to `/` and to `..` inside it → `quickscan=1` reports `HIGH,UPLOADS_PHP` through the link, the signature dry run reports `MALWARE_FOUND` through the link, nothing is reported through the three loop links, and a folder reachable through two links is read once. Without `dryrun` the signature scan reports `ERROR,SYMLINK_NOT_FOLLOWED,...wp-content/uploads` (exit 2) and the file behind the link is unchanged.
- Folders that cannot be listed (`chmod 000` on a top-level folder such as `lost+found`, on a nested one, and on one inside `wp-includes`) → `ERROR,FILE_UNREADABLE,<folder>,cannot list the folder: ...` from the quick scan, the signature scan and `scantimes=1` (exit 2). The quick scan used to die with an uncaught exception on the first and skip the second silently. Skipped when run as root.
- Invalid UTF-8: an access log line with a `\xe9` byte in the flagged request → every line of `format=json` output is a JSON event, and there is a finding. A file name with an invalid byte is tested where the filesystem accepts one (not on macOS/APFS).
- Reference that cannot be used: `checksumdir=` holding a `core-{version}.json` that is not JSON and a plugin manifest with no file list → `ERROR,INTEGRITY_NO_REFERENCE,... (error) - core files were NOT verified` and `... could not fetch reference checksums - its files were NOT verified`, exit 2. A manifest that is simply absent from `checksumdir=` stays `INFO`.
- Core locale: `$wp_local_package = 'pt_BR';` in `wp-includes/version.php` → `Checking core 6.5.2 pt_BR (...)`; with `locale=en_US` the option wins; a value that is not shaped like a locale (`../../x`) is ignored.
- Multisite: `define( 'MULTISITE', true );` in `wp-config.php` is recognised, a commented-out one and `WP_ALLOW_MULTISITE` are not.

**A6. Moved content folder (split-core layout).**

```sh
mkdir -p /tmp/ew/empty /tmp/ew/split/wp/wp-includes /tmp/ew/split/app/uploads/2026 /tmp/ew/split/app/mu-plugins /tmp/ew/split/app/themes/t
echo "<?php \$wp_version = '6.5';" > /tmp/ew/split/wp/wp-includes/version.php
printf "<?php\ndefine('WP_CONTENT_DIR', dirname(__FILE__) . '/../app');\n" > /tmp/ew/split/wp/wp-config.php
echo '<?php echo 1;' > /tmp/ew/split/app/uploads/2026/shell.php
echo '<?php' > /tmp/ew/split/app/mu-plugins/m.php
cp /tmp/ew/site/ndsw.js /tmp/ew/split/app/themes/t/x.js   # from A3, before the cleanup run
$EW scanall=1 scandirectory=/tmp/ew/split/wp checksumdir=/tmp/ew/empty
$EW scandirectory=/tmp/ew/split/wp                         # cleanup run
$EW scandirectory=/tmp/ew/split/wp contentdir=/tmp/ew/split/app dryrun=1
```

Expect from scanall: `INFO,CONTENT_DIR,/tmp/ew/split/app,content folder is ... (WP_CONTENT_DIR in ...)`, `HIGH,UPLOADS_PHP` for `shell.php`, `INFO,MU_PLUGIN` for `m.php`, and `HIGH,MALWARE_FOUND` for `x.js`, all under `/tmp/ew/split/app` (none of them were found before this check existed). The cleanup run without `contentdir=` prints `ERROR,CONTENT_DIR_UNKNOWN,...cleanup and restore do not follow a wp-config.php define out of the root...` and leaves `x.js` untouched; with `contentdir=` and `dryrun=1` it reports `MALWARE_FOUND` there. Then:

- `mkdir -p /tmp/ew/split/wp/wp-content/uploads && echo '<?php' > /tmp/ew/split/wp/wp-content/uploads/old.php` and rerun `quickscan=1`: the `CONTENT_DIR` detail says `<root>/wp-content` exists too and is also scanned, and `old.php` is reported as well.
- Set the define to `$webroot . '/app'`: `ERROR,CONTENT_DIR_UNKNOWN,...cannot evaluate...`. Set it to `'/'` or `__DIR__ . '/..'`: `ERROR,CONTENT_DIR_UNKNOWN,...refused...`.
- Remove the define and `wp-content`: `ERROR,CONTENT_DIR_UNKNOWN,...no wp-content folder under the root...`.
- `contentdir=/nonexistent` → `Error: contentdir=/nonexistent is not a directory`, exit 1.
- On a standard layout none of these findings appear: `tests/regress.sh` stays `failed=0`.

---

**A7. Built-in detection signatures.** `tests/regress.sh` copies `tests/fixtures/detection/*.txt` to a work folder under their real extensions and expects every `pos--<rule>` to report `MALWARE_FOUND` for that rule, every `neg--*` to report nothing, every rule in `Signatures::builtin_detection()` to have a positive, a custom signature that backtracks without end to report `ERROR,SIGNATURE_ERROR` naming it, a 540 KB one-line `chr()` chain to be caught by `php_chr_chain` with no engine error, the split-string fixture to say `matched after joining split strings`, and a real (non-dry) run to leave every file byte-identical. By hand, for false positives: `php bin/facheiro.php dryrun=1 scandirectory=/path/to/clean-wordpress` and the same over a folder of unpacked popular plugins (at least WooCommerce, Jetpack, Elementor, Yoast SEO, Wordfence, Sucuri, All In One WP Security, UpdraftPlus, Duplicator, WP File Manager, Code Snippets) must report no `MALWARE_FOUND` and no `SIGNATURE_ERROR`. **PASTE any hit** with the plugin and version. For coverage, point it at a webshell corpus (for example php-malware-finder's `data/samples`, never inside a web root) with `allfiles=1`.

## B. Integrity — live wordpress.org API ← the untested part

**B1. Clean baseline.** `$EW scanintegrity=1 scandirectory=$WP`

Expect: `Checking core <version> (~1500 files)`, `Checking plugin akismet <version> (...)`, `INFO,INTEGRITY_NO_REFERENCE,...hello.php,single-file plugin...`, and a summary of `0 modified, 0 missing, 0 extra` on the fresh tree. **PASTE the full output** — especially if anything reports MODIFIED/EXTRA on a fresh download, or any `NO_REFERENCE ... (error)` (that would mean an API response shape I need to adjust for).

**B2. Tampering is caught.**

```sh
echo "// tampered" >> $WP/wp-includes/functions.php
touch $WP/wp-includes/zz-facheiro-extra.php
touch $WP/wp-content/plugins/akismet/zz-facheiro-extra.php
rm $WP/wp-admin/link.php
$EW scanintegrity=1 scandirectory=$WP
```

Expect exactly four findings: `HIGH,INTEGRITY_MODIFIED` (functions.php), `HIGH,INTEGRITY_EXTRA` ×2, `LOW,INTEGRITY_MISSING` (link.php), summary `1 modified, 1 missing, 2 extra`. **PASTE if it differs.**

**B3. Offline parity.** Using the core version from B1's output:

```sh
mkdir -p /tmp/ew/checksums
VER=<version from B1>
AKVER=<akismet version from B1>
curl -o /tmp/ew/checksums/core-$VER.json "https://api.wordpress.org/core/checksums/1.0/?version=$VER&locale=en_US"
curl -o /tmp/ew/checksums/plugin-akismet-$AKVER.json "https://downloads.wordpress.org/plugin-checksums/akismet/$AKVER.json"
$EW scanintegrity=1 scandirectory=$WP checksumdir=/tmp/ew/checksums
```

Expect: identical findings to B2. Then undo B2's tampering (`rm` the two zz files; simplest for the rest: re-extract the zip and re-run the `find ... touch` normalization).

**B4 (optional, real site).** Run B1 against a copy of a real site — ideally one with premium plugins and one with a non-`en_US` locale (`locale=xx_XX`). **PASTE the full output**: real-world noise (legit `INTEGRITY_EXTRA` from plugins writing into their own directories, locale-related core mismatches) is exactly what I need to build the ignore list from.

---

## C. Timestamps

**C1. Clean baseline.** `$EW scantimes=1 scandirectory=$WP`

Expect on the normalized fresh tree: `Timestamp scan complete: 0 outliers, 0 possible timestomps...`.

**C2. Post-install edit is caught** (the backdoored-plugin-file case). Age akismet so it has an install-time cluster in the past, then drop one new file:

```sh
find $WP/wp-content/plugins/akismet -exec touch -t 202601011200 {} +
echo "<?php // planted" > $WP/wp-content/plugins/akismet/zz-outlier.php
$EW scantimes=1 scandirectory=$WP
```

Expect exactly one finding: `MEDIUM,TIMESTAMP_OUTLIER,...zz-outlier.php,plugin akismet: modified <today> but N of N+1 files cluster around 2026-01-01 12:00`. No TIMESTOMP findings for akismet (all its files now have mtime ≠ ctime — that whole-tree pattern is deliberately suppressed as migration noise).

**C3. Faked mtime is caught.** In a package with natural timestamps (a bundled theme), back-date one file:

```sh
THEME=$(ls -d $WP/wp-content/themes/twenty* | head -1)
echo "<?php // planted" > $THEME/zz-stomp.php && touch -t 202001010000 $THEME/zz-stomp.php
$EW scantimes=1 scandirectory=$WP
```

Expect one new finding: `MEDIUM,TIMESTAMP_TIMESTOMP,...zz-stomp.php,theme ...: content claims to be from 2020-01-01 00:00 but the inode changed <today> ...`. Clean up: `rm` both zz files.

**C4 (optional but the most valuable one). Real-site baseline.** `$EW scantimes=1 scandirectory=/path/to/real/site`

**PASTE the full output** plus roughly how the site is maintained (auto-updates? recently migrated?). A healthy site should produce zero to a handful of findings; whatever legitimate things do show up (recently edited theme files, plugin-generated files) are the tuning input for the thresholds (2h cluster tolerance, 5% outlier limit, 30-day timestomp gap).

---

## D. Phase 3 — correlation and restore (live)

**D1. Log-to-file correlation.** Reuses A4's log (timestamps are UTC, so create the file's mtime in UTC too):

```sh
echo "<?php // planted" > $WP/zz-corr.php
TZ=UTC touch -t 202609201006 $WP/zz-corr.php
$EW scanlog=/tmp/ew/access.log correlate=1 scandirectory=$WP
```

Expect: the usual LOG_IOC report, then `HIGH,LOG_FILE_CORRELATION,...zz-corr.php,modified ... within 300s of flagged traffic: access.uploads.php ...` with the example request line, and `Correlation complete: 1 file(s)...`. No other file in the tree should correlate. Clean up: `rm $WP/zz-corr.php`.

**D2. Plugin restore (live download).**

```sh
echo "// tampered" >> $WP/wp-content/plugins/akismet/akismet.php
rm $WP/wp-content/plugins/akismet/index.php
$EW scanintegrity=1 restore=1 dryrun=1 scandirectory=$WP        # preview
$EW scanintegrity=1 restore=1 quarantinedir=/tmp/ew/quarantine scandirectory=$WP
$EW scanintegrity=1 scandirectory=$WP                            # rescan
ls -R /tmp/ew/quarantine
```

Expect: preview reports two `INFO,INTEGRITY_RESTORABLE` and changes nothing; the real run reports two `INFO,INTEGRITY_RESTORED`; the rescan comes back `0 modified, 0 missing, 0 extra`; the quarantine dir holds `plugin-akismet-<ver>/akismet.php.quarantine` containing your `// tampered` line (only the modified file — the deleted one had nothing to preserve). **PASTE if it differs.**

**D3. Core restore (live download, ~30 MB).**

```sh
echo "// tampered" >> $WP/wp-includes/functions.php
$EW scanintegrity=1 restore=1 quarantinedir=/tmp/ew/quarantine scandirectory=$WP
$EW scanintegrity=1 scandirectory=$WP
```

Expect: `INFO,INTEGRITY_RESTORED,...functions.php,core <ver>: pristine copy restored...` and a clean rescan. This is the one live path with no offline equivalent tested (the full core zip download + `wordpress/` prefix extraction), so **PASTE the output either way.**

**D4. Restore stays inside the package (offline).** Covered by `tests/regress.sh` ("restore through symlink refused"). By hand: in a fake root, make a verified plugin's subfolder a symlink to a folder outside the site (`ln -s /tmp/ew/outside $WP/wp-content/plugins/hello-dolly/sub`), give `checksumdir` a manifest that lists `sub/extra.php` and a zip that holds it, and run `scanintegrity=1 restore=1 checksumdir=... scandirectory=$WP`. Expect `ERROR,RESTORE_FAILED,...sub/extra.php,...resolves outside the package directory` and nothing written to `/tmp/ew/outside`. A plugin whose header says `Version: ../../x` reports `INTEGRITY_NO_REFERENCE ... could not determine the installed version`.

---

## E. Database scan

Run `bash tests/integration.sh` on Linux, macOS, or WSL with a local Docker engine on a Unix socket and PHP CLI with `mysqli` for the automated MariaDB fixture. It covers standalone CLI results and scanner resumption on a single site and a 27-site network, including the failure exit codes for wrong credentials and a wrong table prefix. The fixture is isolated from existing databases. The suite fails if its database cannot start or cannot be scanned.

For the live WordPress and WP-CLI cases below, run against `$WP` (or a copy of a real site). The scan is **read-only** — it issues only SELECTs — but run it against a staging copy if you're cautious.

**E1. Baseline on a clean install.** `$EW scandb=1 scandirectory=$WP`

Expect: a `DB_ADMIN_USER` INFO line per administrator, `DB_SITE_URL` INFO lines for `siteurl`/`home`, and `0 flagged options, 0 flagged posts`. On a fresh install this should be all INFO (exit 0). **PASTE the output** — real sites carry legitimate `<script src=...>` analytics snippets in options that flag as `DB_OPTION_IOC` (MEDIUM); those are the tuning input for the option signatures.

**E2. Planted artifacts are caught.** On a throwaway DB:

```sql
INSERT INTO wp_options (option_name, option_value) VALUES ('ew_test','<script>eval(atob("eA=="))</script>');
UPDATE wp_options SET option_value='http://evil.example/' WHERE option_name='siteurl';
-- create a fresh admin through wp-admin, or:
-- INSERT a user + wp_usermeta row with meta_key wp_capabilities LIKE '%administrator%'
```

Expect: `HIGH,DB_OPTION_IOC` for `ew_test` with the `e.g.` excerpt showing the `eval(atob(` itself, `HIGH,DB_SITE_URL` for the non-URL... (`http://evil.example/` is a valid URL so it reports INFO — the point is it should now differ from your real address, which the operator eyeballs), and `MEDIUM,DB_NEW_ADMIN` for the new admin. Remember to restore `siteurl` afterward or the site breaks.

Role tampering: with a role-editor plugin (or by editing `wp_user_roles` directly) grant `manage_options` to the Subscriber role. Expect `MEDIUM,DB_ROLE_CAPS,db:wp_options:wp_user_roles,role "subscriber" holds administrator-level capabilities: manage_options ...`. The Editor role's default `unfiltered_html` must NOT flag. Save a few revisions of a post containing `<?php` — expect exactly one `DB_POST_IOC` for the live post, none for the revisions.

**E3. Non-standard setups.** If your site uses a custom `$table_prefix`, external DB host, or has `wp-config.php` one level above the web root, confirm E1 still connects. **PASTE any connection error** — DB_HOST parsing (socket vs port vs IPv6) is the most likely real-world snag. A commented-out `// define('DB_HOST', ...)` left above the live one must be ignored.

**E4. Failures are loud, not silent.** Temporarily set a wrong `DB_PASSWORD` (or `$table_prefix`) in a *copy* of wp-config.php and point `scandirectory` at that copy's root:

- `$EW scandb=1 scandirectory=$COPY` → `Error: could not connect ...`, exit 1; with `format=json` the only stdout line is `{"event":"error",...}`.
- `$EW scanall=1 scandirectory=$COPY` → the sorted report contains `ERROR,DB_UNAVAILABLE,...wp-config.php,... the database was NOT scanned` and exit is at least 2. With a wrong prefix instead: three `ERROR,DB_QUERY_FAILED` lines (users, options, posts).

**E5. Multisite.** Needs a network with at least three sites (Docker: `wordpress:php8.2-apache` + `mariadb:11`, then `wp core multisite-convert` and `wp site create --slug=two`, `--slug=three`). Plant, on sub-sites only:

```sql
INSERT INTO wp_2_options (option_name, option_value) VALUES ('ew_sub_test','<script>eval(atob("eA=="))</script>');
INSERT INTO wp_3_posts (post_author, post_date, post_date_gmt, post_content, post_title, post_excerpt, post_status, post_name, to_ping, pinged, post_modified, post_modified_gmt, post_content_filtered, post_type)
  VALUES (1, NOW(), NOW(), 'sub <?php eval($_POST[1]); ?>', 'Sub injected', '', 'publish', 'sub-injected', '', '', NOW(), NOW(), '', 'post');
-- grant manage_options to the Subscriber role of site 3 (edit wp_3_user_roles as in E2)
UPDATE wp_sitemeta SET meta_value = 'a:3:{i:0;s:5:"admin";i:1;s:9:"evilsuper";i:2;s:5:"ghost";}' WHERE meta_key = 'site_admins';
UPDATE wp_sitemeta SET meta_value = 'a:2:{s:13:"gone/gone.php";i:1700000000;s:19:"../../uploads/x.php";i:1700000000;}' WHERE meta_key = 'active_sitewide_plugins';
```

and with WP-CLI a rogue administrator of one sub-site and an extra super admin: `wp user create rogue rogue@example.test`, `wp user set-role rogue administrator --url=<site 2>`, `wp user create evilsuper evil@example.test`, `wp super-admin add evilsuper` (the SQL above then adds `ghost`, a login with no user).

Expect, the same findings from `wp facheiro db` (run with `--url=` of the main site and of a sub-site: the same findings; the count of options scanned can differ by one or two, WP-CLI itself writes transients between runs), from an admin scan (`Facheiro_Job::start()` / `step()`, or the Network Admin page) and from the standalone CLI pointed at a root whose `wp-config.php` has literal credentials and `define( 'MULTISITE', true );`:

- `HIGH,DB_OPTION_IOC,db:wp_2_options:ew_sub_test,...` and `HIGH,DB_POST_IOC,db:wp_3_posts:ID=<n>,...`;
- `MEDIUM,DB_ROLE_CAPS,db:wp_3_options:wp_3_user_roles,role "subscriber" ...`;
- `MEDIUM,DB_NEW_ADMIN,db:wp_users:ID=<n>,administrator of site 2 "rogue" ...`, and one `DB_ADMIN_USER`/`DB_NEW_ADMIN` line per administrator per site, each saying `of site N`;
- `DB_SITE_URL` INFO lines for every site (`db:wp_2_options:siteurl` ...);
- `MEDIUM,DB_NEW_ADMIN,db:wp_sitemeta:site_admins,super admin "evilsuper" ... (user ID <n>) ...` (`INFO,DB_SUPER_ADMIN` for a super admin older than 30 days) and `LOW,DB_SUPER_ADMIN,db:wp_sitemeta:site_admins,super admin login "ghost" has no user account ...`;
- `HIGH,DB_ACTIVE_PLUGIN,db:wp_sitemeta:active_sitewide_plugins,active plugin path escapes the plugins directory: ../../uploads/x.php` and the LOW line for `gone/gone.php`;
- the summary `Database scan complete: 3 site(s), 2 super admin(s), ...`, and no `DB_MULTISITE_PARTIAL` (that finding is gone).

Scale and resumability: create 60 more sites (`wpmu_create_blog()` in a `wp eval` loop), plant an option on one of the last ones, and confirm it is reported, that the progress shows the sites in batches of 25, and that `php tests/chunking.php <root>` prints `IDENTICAL`. Failures stay loud: a `wp_blogs` row for a site with no tables reports `ERROR,DB_QUERY_FAILED,db:wp_<id>_options,...` and `...wp_<id>_posts,...`; with a wrong `$table_prefix` the scan reports `DB_QUERY_FAILED` for `sitemeta`, `users` (twice: super admins, administrators of site 1), `options`, `posts` and `blogs` (`the list of sites could not be read past id 1, the sites after it were NOT scanned`). A `site_admins` value that is not a serialized list, or no `site_admins` row at all, is a `LOW,DB_SUPER_ADMIN` finding. A single site gives byte-for-byte the output it gave before (no `of site`, no `SITES` in the JSON summary).

---

## F. The plugin

Run `bash tests/integration.sh --web` to compare uninterrupted and resumed scans through the authenticated panel and recovery HTTP routes with the disposable MariaDB fixture from E. The web tests need PHP CLI 7.4+ with `curl`, `proc_open`, and the `json` and `hash` extensions (for example, PHP 8.4). The command provisions its own WordPress files and needs no WP-CLI. Add the Playwright reload tests against the same fixture with `bash tests/integration.sh --browser`. See the browser setup in [Development](docs/development.en.md#development). Use a separate WordPress installation and WP-CLI for the live cases below.

Install the repo as `wp-content/plugins/facheiro` on a disposable site (a symlink works) and activate it with `WP_DEBUG` and `WP_DEBUG_LOG` on. Nothing plugin-specific should appear in `wp-content/debug.log` at any point below (WordPress' own "could not establish a secure connection to WordPress.org" warnings on an offline box are not ours).

**F1. Activation and WP-CLI parity.** `wp plugin activate facheiro` creates `{prefix}facheiro_findings`. Then, with the E2 artifacts planted plus a PHP file under `wp-content/uploads/`, a dotfile PHP under `wp-content/`, an mu-plugin, a `.user.ini` with `auto_prepend_file`, and the A3 `ndsw` payload in a `.js` under `wp-content/themes/`:

```sh
wp facheiro scanall --log=/path/to/logs --format=json; echo "exit=$?"
wp facheiro db --format=json | sort > /tmp/ew/db-wpcli.txt
php bin/facheiro.php scandb=1 format=json scandirectory=$(wp eval 'echo ABSPATH;') | sort > /tmp/ew/db-cli.txt
diff /tmp/ew/db-wpcli.txt /tmp/ew/db-cli.txt && echo IDENTICAL
```

Expect: exit 3 and finding types `UPLOADS_PHP`, `HIDDEN_PHP`, `MU_PLUGIN`, `PHP_PREPEND`, `MALWARE_FOUND` (dry run), `DB_NEW_ADMIN`/`DB_ADMIN_USER`, `DB_ROLE_CAPS`, `DB_OPTION_IOC`, `DB_POST_IOC`, `DB_SITE_URL`, `LOG_IOC`, plus `INTEGRITY_*` lines (on a networked site the live checks from section B apply; offline every package is `INTEGRITY_NO_REFERENCE`). The `$wpdb` and mysqli database scans must be line-for-line identical. **PASTE the type counts.**

**F2. Cleanup and restore from WP-CLI.** `wp facheiro scan --dryrun` → `MALWARE_FOUND` exit 3, file unchanged; `wp facheiro scan` → `MALWARE_CLEANED`, payload gone, the `var legit`/`console.log` lines intact. On a networked site, D2's tampered `functions.php`: `wp facheiro integrity --restore --dryrun` → `INTEGRITY_RESTORABLE`; `wp facheiro integrity --restore --quarantine-dir=/tmp/ew/quarantine` → `INTEGRITY_RESTORED` and a `*.quarantine` copy.

**F3. Admin page.** Facheiro in the admin menu, right below Tools, with the Facheiro mark as its icon in every admin colour scheme (in the Network Admin on multisite; the old `tools.php?page=facheiro` address redirects there): enter the log directory on the **Settings** tab (**Access logs**) and save (the page comes back to that tab), then **Start scan** on the Scan tab, which no longer shows the settings. The progress bar advances through "Quick checks … Malware signatures (dry run)"; reload the page mid-scan and it resumes; when done the page reloads with the findings table sorted HIGH, ERROR, MEDIUM, LOW, INFO, the filter counts matching, and both exports downloading. The JSON export must carry the same (severity, type) multiset as `wp facheiro scanall --format=json` for the same log path. `node tests/admin-ui.js` (Playwright; `FACHEIRO_URL`, `FACHEIRO_USER`, `FACHEIRO_PASS`, `FACHEIRO_LOG`) automates this and prints the counts. Confirm that nothing on disk changed (the `.js` payload is still there after an admin scan) and that `wp-content/uploads/facheiro/` holds no job folder once the scan is finished.

**F4. Access control.** Logged in as a Subscriber/Editor, `admin.php?page=facheiro` → "You are not allowed"; an `admin-ajax.php` POST with `action=facheiro_step` and no nonce → HTTP 403; `admin-post.php?action=facheiro_export&format=json` logged out → no finding lines in the response.

**F5. Uninstall.** `wp plugin deactivate facheiro && wp plugin uninstall facheiro --skip-delete` → the findings table, the `facheiro_*` options (job, lock, settings, db version, false positives, signatures), the `facheiro_*` cron events and `wp-content/uploads/facheiro/` are gone. Reactivate → the table is recreated.

**F6. Large tables.** Pad the database (30k posts with ids 13 apart, a block of 600 consecutive posts that all contain `<iframe`, 20k options with ids 17 apart, `autoload='no'`, a planted injection every 1000 rows; the SQL is in the plugin's git history under "range paging"). Then `wp facheiro db --format=json | sort` must equal `php bin/facheiro.php scandb=1 format=json | sort` (range paging vs streaming), and an admin scan with the step budget forced down (copy `tests/mu-plugin-test-hooks.php` into `wp-content/mu-plugins/` and `wp option update facheiro_test_budget 0.05`) must finish with the same `DB_*` rows in the findings table and show "Scanning database: … past id …" messages while it runs. A step that dies (`wp option update facheiro_test_die 1`, then start a scan) must leave the job **failed** with "PHP stopped the request: facheiro test fatal" on the next status read, with no `facheiro_job_lock` option left behind; a step that exits silently (`facheiro_test_exit 1`) must fail the job after three attempts with "cut short 3 times". Remove the mu-plugin afterwards. **PASTE the step counts.**

**F7. Background runner and schedule.** With `tests/mu-plugin-test-hooks.php` installed and `wp option update facheiro_test_chunk 2` (short cron chunks, so hand-overs happen):

```sh
wp eval 'Facheiro_Job::start(array(), "manual", true); Facheiro_Cron::kick();'   # no browser anywhere
watch -n 3 'wp option get facheiro_job --format=json | head -c 200; wp cron event list | grep facheiro'
FACHEIRO_LOG=/path/to/logs node tests/background-ui.js                             # settings, leave-and-return, browser runner
wp option update facheiro_test_no_loopback 1 && node tests/background-ui.js --stale; wp option delete facheiro_test_no_loopback
wp cron event run facheiro_scheduled_scan                                           # a scheduled run, started by cron
wp plugin deactivate facheiro && wp cron event list | grep facheiro; wp plugin activate facheiro
```

Expect: the WP-CLI-started job reaches `done` on its own, the web server log shows a chain of `POST /wp-cron.php` requests (one per chunk), and no `facheiro_run_job` event or `facheiro_job_lock` option is left when it ends. `background-ui.js` must report "Settings saved." without a warning, a "Next scan" on the chosen weekday and time in the site's timezone (`wp cron event list` shows `facheiro_scheduled_scan` with recurrence `1 week`), a background scan that completes while the tab is on the dashboard with **zero** `facheiro_step` requests from the tab, and a browser-runner scan that does send them. With the loopback blocked, `--stale` must see the page kick WP-Cron once, take over after about 150 s ("continues from this tab") and finish the scan. The scheduled run creates a job with `origin=schedule` that completes in the background and shows "Last automatic scan: complete". Deactivation leaves no `facheiro_*` cron events and cancels a running job; activation re-creates the recurring event from the saved settings. Nothing in `debug.log`. **PASTE the takeover time and the wp-cron request count.**

**F8. False positives and samples.** After a finished admin scan with the F1 fixtures:

```sh
node tests/findings-ui.js /tmp/ew/downloads      # mark + undo, sample download, bad nonce -> 403
7z x -pinfected /tmp/ew/downloads/sample-*.zip    # or PHP ZipArchive::setPassword('infected')
echo '// x' >> wp-content/.hidden.php             # after marking the HIDDEN_PHP finding, then rescan
```

Expect: the marked finding leaves "All" and the severity counts and appears under "False positives" with the note and who marked it; undo brings it back. The zip holds `<sha256>.sample` (AES-256, password `infected`), `manifest.json` (relative path, SHA-256 at scan and now, finding) and `README.txt`; the extracted file hashes to the SHA-256 shown on the page. A sample request for `wp-config.php` or a file outside the root is refused. A marked file that changes comes back on the next scan with "Marked as a false positive before, but the file changed since"; a marked database finding stays hidden while its value is unchanged. Then change the marked option's value so the same signature still matches (`wp option update <name> '<script src="https://other.test/y.js"></script>'`) and rescan: it comes back with "Marked as a false positive before, but the stored value has changed since" (`fp` = 2). The JSON export carries the marked finding with `"false_positive": true`; the text export leaves it out. `node tests/admin-ui.js` still reports "export matches table: yes".

**F9. Signature editor.** Plant `wp-content/plugins/acme/loader.php` containing `acme_loader` and `eval($x)` (with `$x` from somewhere other than the request, and the file over 800 bytes, so the built-in rule for small dynamic calls does not match), then `node tests/signatures-ui.js` and a new scan. Expect: a non-compiling regex is refused with the form kept; the tester matches the fixture by path and a pasted sample, refuses `../../etc/passwd` and `wp-config.php`; disable/enable, JSON import, export and delete work; an anonymous POST is refused. The scan then reports `MEDIUM,SIGNATURE_MATCH,…/acme/loader.php,custom.acme-loader: ACME loader backdoor (custom signature, report only)` in the admin table, `wp facheiro scanall` and `wp facheiro scan --dryrun`; a real `wp facheiro scan` on that folder leaves the file byte-identical. A custom `db_post` signature for a plain spam link (no `<?php`, `eval(` or `<iframe` in the post) reports `DB_POST_IOC` for that post. The examples in `docs/examples/signatures.json` import cleanly, each matches its sample from `docs/writing-signatures.md`, and none matches a clean WordPress install (`php bin/facheiro.php dryrun=1 signatures=docs/examples/signatures.json scandirectory=/path/to/clean-wordpress` reports no `SIGNATURE_MATCH`). The standalone CLI with `signatures=<exported file>` reports the same line, and `tests/regress.sh` covers precedence and regex diagnostics.

**F10. AI assistants (WordPress 6.9+).** Install the [MCP Adapter](https://github.com/WordPress/mcp-adapter) (from a git checkout: `COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev` so the Jetpack autoloader is generated) and activate it. `wp mcp-adapter list` shows the default server with 1 prompt. Then, with a user that lacks `manage_options` (not the F1 subscriber, whose role the fixture gave `manage_options`):

```sh
wp user create ew-author author@example.test --role=author
node tests/mcp-stdio.js "wp --path=$(wp eval 'echo ABSPATH;')" admin ew-author
```

Expect "all good": 14 `facheiro/*` abilities discovered plus the `facheiro-triage` prompt; a scan started with `origin assistant` reaches `done` with **0** `advance-scan` calls while WP-Cron works (get-status must see progress made by other processes); `read-flagged-file` returns the uploads shell with the scan-time hash and refuses a database finding; a candidate signature matches the fixture but not `wp-includes/version.php`, `/.*/` is refused, and testing against `wp-config.php` is refused; mark/unmark round-trips and the saved rule shows `via: assistant` (the admin page says "by an AI assistant acting as …"); a saved access-log path that no longer exists does not stop `start-scan`; the author gets "Permission denied". Then connect a real client (Claude Desktop, Claude Code or Antigravity) with the configuration from the **AI assistants** tab, ask it to "use the Facheiro triage prompt", and check that it explains the findings without claiming to have cleaned anything. **PASTE the client used and anything it got wrong.**

**F11. Hardening.** On an **Apache or LiteSpeed** site (`AllowOverride All`), open Facheiro > Hardening, keep **Recommended** and **Apply protections**, then **Check now**; or run `node tests/hardening-ui.js` (`FACHEIRO_URL` pointing at that site). Then by hand:

```
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/wp-content/uploads/<any existing .php>   # 403
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/wp-includes/version.php                  # 403
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/wp-config.php                            # 403
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/.git/config                              # 403 (or 404 with no .git)
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/wp-includes/js/tinymce/wp-tinymce.php    # 200
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/.well-known/<an existing file>           # 200
curl -s -o /dev/null -w '%{http_code}\n' https://SITE/.well-known/nothing-here                 # 404 from WordPress, never 403 (also with no .well-known folder on disk)
```

Expect: each Recommended protection "Protected", the site, login, admin, permalinks, REST API (`/wp-json/`) and WP-Cron still working, and the root `.htaccess` keeping the WordPress block and anything else that was there. **Remove Facheiro rules** must leave every `.htaccess` byte-identical to before (`md5sum` before and after) and delete the files Facheiro created. Rollback: on a host where `.htaccess` may not set `Options` (`AllowOverride FileInfo AuthConfig Limit`), applying Recommended must report that the site stopped responding and leave every file as it was; without "Turn off folder listings" it applies. Same when only a sub-folder refuses the rules (`<Directory …/wp-includes> AllowOverride FileInfo`, then `wp facheiro harden --features=core_includes --apply`): rolled back, although the home page never failed. No loopback (point `home` and `siteurl` at an address nothing answers, e.g. `http://127.0.0.1:9`): `--apply` must refuse and write nothing, the Hardening tab then shows **Apply without the safety check**, `--apply --unverified` writes with the "not verified" warning, and `--remove` works without the flag. **Nginx:** `wp facheiro harden --server=nginx --preset=strict --print > /etc/nginx/snippets/facheiro.conf`, `include snippets/facheiro.conf;` in the server block above `location ~ \.php$`, `nginx -t && systemctl reload nginx`, then `wp facheiro harden --check --preset=strict` (exit 0) and the same curls. **PASTE the server, the check output and anything that broke.**

**F12. Recovery mode.** Create a key on Facheiro > Recovery (copy it: it is shown once). Break the site on purpose: put a must-use plugin with a syntax error in `wp-content/mu-plugins/` (the site and the admin show a critical error). Open `wp-content/plugins/facheiro/recovery.php`, sign in, and run the scan; or run `node tests/recovery.js /path/to/wordpress`. Expect: "What broke the site" names the broken file; the scan completes with the same (severity, type) findings as `php bin/facheiro.php scanall=1 scandirectory=/path/to/wordpress format=json`; the export matches the table. Then: with a generated key, 12 wrong keys still let the right key in; with a hand-written key, the 11th attempt from the same client within 15 minutes gets 429 even with the right key, while another client (different `X-Forwarded-For` behind a proxy) still signs in; a job file edited to drop `dryrun` or add `restore` still runs report-only (the files stay byte-identical); a temp state folder owned by another user is ignored; a POST without the page token gets 403; an expired key, a revoked key and a hand-written key under 24 characters all give 404, even with a session cookie; a hand-written key of 24+ characters works and the page warns that it never expires; `includes/recovery/app.php` and `wp-content/facheiro-recovery-key.php` requested over HTTP show nothing (`includes/recovery/app.js`, the page's script, is plain JavaScript and holds no data). **PASTE the PHP version, whether the page was served over HTTPS, and the scan duration.**

**F14. Portuguese first, English second.** With your user's language set to Português do Brasil (Users > Profile), or to any language that is not English, open each Facheiro tab: every label, button, help text, notice and confirmation is in Portuguese, and the scan progress shows the stage names in Portuguese. Switch your user to English (United States), then to English (UK): every tab reads in English both times, with no Portuguese left over, and saved hardening check results read in English for you and in Portuguese for a Portuguese-speaking admin. Open the recovery page with a browser set to Portuguese, or to a language that is neither: it comes up in Portuguese (sign-in, errors, "O que quebrou o site", scan progress, results headings); with a browser set to English it comes up in English, and the header link switches both ways; finding details stay English with a note saying so. The Playwright suites assert English text, so run them on a site whose language is English. **PASTE any wording that reads wrong to a native speaker.**

**F15. Tamper detection.** `tests/checksums.sh` (no WordPress needed) and, on the test site, `WP_PATH=/path/to/wordpress WP_CLI="wp" tests/tamper.sh` and `node tests/tamper-ui.js` (same `WP_PATH`/`WP_CLI`, plus `FACHEIRO_URL`). Expect "0 failed" and "all checks passed". By hand on a real site: append a comment line to `wp-content/plugins/facheiro/includes/engine/signatures.php` and run a scan: the first stage, *Facheiro self-check*, reports it HIGH and every Facheiro tab shows the "own files were changed" warning; put the file back. Then, in phpMyAdmin or `wp option`, add an entry to `facheiro_false_positives` (or edit one) and delete a custom signature from `facheiro_signatures`: the Scan tab lists both, the false positive is badged and ignored, **Keep** / **Acknowledge** clear them, and `wp facheiro seal status` exits 0 again. Delete `wp-content/facheiro-seal.php`: the next page load recreates it and warns until "The saved settings are correct". **PASTE the reference the self-check used (wordpress.org or the shipped list) and anything that looked wrong.**

**F16. Findings the table would refuse.** Plant an option whose value holds a signature match next to a multibyte character cut in half (or scan an access log line with a stray `\xe9` byte) and run an admin scan: the finding is in the table with U+FFFD where the invalid byte was, and the counts match the rows. Drop the findings table (`wp db query "DROP TABLE wp_facheiro_findings"`) and start a scan: it ends as failed with `... finding(s) could not be saved to wp_facheiro_findings ...`, not as done with zero findings.

**F13. Plugin Check.** With the [Plugin Check](https://wordpress.org/plugins/plugin-check/) plugin installed: `wp plugin check facheiro --format=table`. Run it on the release build, not on the git checkout: `php build/make-zip.php`, then `wp plugin install dist/facheiro.zip --force --activate` on the test site (the zip holds exactly the files listed under `files` in `checksums.json`; GitHub's Download ZIP and `git archive` give the same set through `.gitattributes`). The checkout also holds `tests/`, `build/`, `.claude/` and the like, which Plugin Check reports as `application_detected`, `hidden_files`, `ai_instruction_directory`, `unexpected_markdown_file` and unguarded PHP; rows for those files mean the checkout was checked. Expect zero errors; **PASTE any warnings**. The checks that assume WordPress is loaded (escaping functions, `WP_Filesystem`, `$wpdb`, the HTTP API, nonces) are switched off by a `phpcs:disable` with its reason at the top of each file that also runs without WordPress: the engine, `bin/facheiro.php` and the recovery page. `recovery.php` and `bin/facheiro.php` do nothing when WordPress loaded them; `recovery.php` is still meant to be requested directly, protected by the recovery key, and `readme.txt` says so.

---

## What to paste back

1. B1 output (always), B4/C4 outputs if you can run them (always), `php -v` and the OS.
2. Any test whose result differs from the stated expectation.
