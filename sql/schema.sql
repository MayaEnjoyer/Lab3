CREATE DATABASE IF NOT EXISTS lab3db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE lab3db;

DROP TABLE IF EXISTS refresh_tokens;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
                       id INT UNSIGNED NOT NULL AUTO_INCREMENT,
                       username VARCHAR(50) NOT NULL,
                       email VARCHAR(150) NOT NULL,
                       password_hash VARCHAR(255) NOT NULL,

                       role VARCHAR(20) NOT NULL DEFAULT 'user',

                       oauth_provider VARCHAR(20) NULL,
                       oauth_sub VARCHAR(128) NULL,

                       created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                       updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                       last_login TIMESTAMP NULL DEFAULT NULL,

                       PRIMARY KEY (id),
                       UNIQUE KEY uq_users_username (username),
                       UNIQUE KEY uq_users_email (email),
                       KEY idx_oauth (oauth_provider, oauth_sub)
) ENGINE=InnoDB;

CREATE TABLE refresh_tokens (
                                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                                user_id INT UNSIGNED NOT NULL,

                                token_hash CHAR(64) NOT NULL, -- sha256 hex
                                expires_at DATETIME NOT NULL,

                                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                                revoked_at DATETIME NULL DEFAULT NULL,

                                PRIMARY KEY (id),
                                UNIQUE KEY uq_token_hash (token_hash),
                                KEY idx_user (user_id),
                                CONSTRAINT fk_refresh_user
                                    FOREIGN KEY (user_id) REFERENCES users(id)
                                        ON DELETE CASCADE
) ENGINE=InnoDB;
