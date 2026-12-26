-- Minimal WordPress tables read by the database integration tests.
-- This script runs only inside the disposable MariaDB fixture.
CREATE DATABASE fixture_single CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE fixture_single;

CREATE TABLE fixture_users (
    ID BIGINT UNSIGNED PRIMARY KEY,
    user_login VARCHAR(60) NOT NULL UNIQUE,
    user_email VARCHAR(100) NOT NULL,
    user_registered DATETIME NOT NULL
);
CREATE TABLE fixture_usermeta (
    umeta_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT UNSIGNED NOT NULL,
    meta_key VARCHAR(191) NOT NULL,
    meta_value LONGTEXT NOT NULL,
    KEY (user_id, meta_key)
);
CREATE TABLE fixture_options (
    option_id BIGINT UNSIGNED PRIMARY KEY,
    option_name VARCHAR(191) NOT NULL UNIQUE,
    option_value LONGTEXT NOT NULL
);
CREATE TABLE fixture_posts (
    ID BIGINT UNSIGNED PRIMARY KEY,
    post_title TEXT NOT NULL,
    post_type VARCHAR(20) NOT NULL,
    post_content LONGTEXT NOT NULL
);

INSERT INTO fixture_users VALUES
    (3, 'fixture_admin', 'first@example.test', '2018-01-01 12:00:00'),
    (17, 'second_admin', 'second@example.test', '2018-02-01 12:00:00'),
    (21, 'fixture_reader', 'reader@example.test', '2018-03-01 12:00:00');
INSERT INTO fixture_usermeta (user_id, meta_key, meta_value) VALUES
    (3, 'fixture_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
    (17, 'fixture_capabilities', 'a:1:{s:13:"administrator";b:1;}'),
    (21, 'fixture_capabilities', 'a:1:{s:10:"subscriber";b:1;}');
INSERT INTO fixture_options VALUES
    (3, 'siteurl', 'https://single.example.test'),
    (11, 'home', 'https://single.example.test'),
    (24, 'blogname', 'Database integration fixture'),
    (40, 'fixture_notice', 'Documentation example as plain text: String.fromCharCode(65)');
INSERT INTO fixture_posts VALUES
    (5, 'First documentation example', 'post', 'Plain text about String.fromCharCode(65).'),
    (41, 'Second documentation example', 'page', 'Plain text about String.fromCharCode(66).'),
    (83, 'Saved revision', 'revision', 'Plain text about String.fromCharCode(67).'),
    (101, 'Ordinary post', 'post', 'Plain prose without a scanner indicator.');

CREATE DATABASE fixture_network CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE fixture_network;

CREATE TABLE fixture_users LIKE fixture_single.fixture_users;
CREATE TABLE fixture_usermeta LIKE fixture_single.fixture_usermeta;
CREATE TABLE fixture_options LIKE fixture_single.fixture_options;
CREATE TABLE fixture_posts LIKE fixture_single.fixture_posts;
CREATE TABLE fixture_blogs (
    blog_id BIGINT UNSIGNED PRIMARY KEY,
    domain VARCHAR(200) NOT NULL,
    path VARCHAR(191) NOT NULL
);
CREATE TABLE fixture_sitemeta (
    meta_id BIGINT UNSIGNED PRIMARY KEY,
    meta_key VARCHAR(191) NOT NULL,
    meta_value LONGTEXT NOT NULL,
    KEY (meta_key)
);

INSERT INTO fixture_users VALUES
    (3, 'network_admin', 'network@example.test', '2018-01-01 12:00:00'),
    (17, 'last_admin', 'last@example.test', '2018-02-01 12:00:00');
INSERT INTO fixture_sitemeta VALUES
    (5, 'site_admins', 'a:1:{i:0;s:13:"network_admin";}'),
    (19, 'active_sitewide_plugins', 'a:0:{}'),
    (41, 'fixture_network_name', 'Database integration network fixture');
INSERT INTO fixture_options SELECT * FROM fixture_single.fixture_options;
UPDATE fixture_options SET option_value = 'https://network.example.test'
    WHERE option_name IN ('siteurl', 'home');
INSERT INTO fixture_posts SELECT * FROM fixture_single.fixture_posts WHERE ID = 41;
INSERT INTO fixture_blogs VALUES (1, 'network.example.test', '/');
INSERT INTO fixture_usermeta (user_id, meta_key, meta_value)
    VALUES (3, 'fixture_capabilities', 'a:1:{s:13:"administrator";b:1;}');

DELIMITER //
CREATE PROCEDURE seed_subsites()
BEGIN
    DECLARE site_id INT DEFAULT 2;
    DECLARE site_prefix VARCHAR(24);
    WHILE site_id <= 27 DO
        SET site_prefix = CONCAT('fixture_', site_id, '_');
        INSERT INTO fixture_blogs VALUES (site_id, 'network.example.test', CONCAT('/site-', site_id, '/'));
        INSERT INTO fixture_usermeta (user_id, meta_key, meta_value)
            VALUES (3, CONCAT(site_prefix, 'capabilities'), 'a:1:{s:13:"administrator";b:1;}');

        EXECUTE IMMEDIATE CONCAT('CREATE TABLE ', site_prefix, 'options LIKE fixture_options');
        EXECUTE IMMEDIATE CONCAT('INSERT INTO ', site_prefix, 'options SELECT * FROM fixture_options');
        EXECUTE IMMEDIATE CONCAT('UPDATE ', site_prefix, 'options SET option_value = ',
            QUOTE(CONCAT('https://network.example.test/site-', site_id)),
            ' WHERE option_name IN (''siteurl'', ''home'')');

        EXECUTE IMMEDIATE CONCAT('CREATE TABLE ', site_prefix, 'posts LIKE fixture_posts');
        EXECUTE IMMEDIATE CONCAT('INSERT INTO ', site_prefix, 'posts SELECT * FROM fixture_posts');
        SET site_id = site_id + 1;
    END WHILE;
END//
DELIMITER ;
CALL seed_subsites();
DROP PROCEDURE seed_subsites;

INSERT INTO fixture_usermeta (user_id, meta_key, meta_value)
    VALUES (17, 'fixture_27_capabilities', 'a:1:{s:13:"administrator";b:1;}');
UPDATE fixture_27_posts SET post_title = 'Last subsite documentation' WHERE ID = 41;
