# Stowkey

**Private online file storage. One key instead of a username and password.**

Click once to get a key. Save it. Upload your files. Open them from any browser, on phone or computer, with that key. Every file and every file name is locked before it is stored.

No sign-up, no email, no password to forget.

> **No ready-made website yet.** This is the code for the tool. To use it, someone (you or a person you trust) runs it on a web host that supports PHP. If you are not technical, ask a friend or a hosting company, or follow "Install" below. Trying it on your own computer is one command, see "Test locally".

## What is it good for?

- A private place for files you want to reach from any device
- Backing up documents, scans and photos without an account
- Sharing a vault with someone you trust by sharing the key (they get the same files)

## How to use it

1. Open the site and press **Get your key**.
2. **Save the key.** Copy it or download it, ideally into a password manager. Tick the box that says you saved it.
3. Add your files. They are encrypted and listed in your vault.
4. Next time, press **I already have a key**, paste it, and your files are back.

You can rename files, search them and delete them. Deleted files wait in **Trash** until you restore them or press **Empty Trash**. Each key gets 1 GiB of space.

## Is it safe? What can it not do?

- **Stored files and file names are encrypted.** Someone who steals the server's disk or database cannot read them without your key.
- **Lose the key, lose the files.** There is no reset and no one to ask.
- **Only use a host you trust.** Unlike Sealkey, Stowkey encrypts on the server, so the key is used there while you are logged in. Whoever runs the server could in theory read files of people who are logged in at that moment.
- The server can see how many files you have, how big they are and when you uploaded them (not their names or contents).
- Anyone who has your key has your files. Treat it like a password.

## Questions

**Can the person running the site read my files?** Not when you are logged out and nobody has the key. While you are logged in, the server holds your key, so choose a host you trust, or run it yourself.
**Can I reset my key?** No.
**Do I need an account?** No. The key is the account.
**Want something that never touches a server?** Use [Sealkey](https://github.com/XhienLee/sealkey).

---

# For developers and hosts

A small, self-hosted encrypted file locker written in plain PHP with SQLite. There are no usernames or passwords: registering creates a random access key, and that key is the only way into the vault.

## Features

- Anonymous accounts based on a server-generated UUIDv4 access key
- Every file and filename encrypted, with tamper detection
- Multi-file upload with progress, search, rename, trash, restore, Empty Trash and permanent delete
- 1 GiB storage quota per user
- Files kept outside the web root, so uploads can never be executed or opened by URL

> **There is no key recovery.** If an access key is lost, its files cannot be decrypted by anyone.

## Requirements

- PHP 8.1 or newer with the `sodium`, `pdo_sqlite` and `mbstring` extensions
- Apache with mod_php, or nginx with PHP-FPM
- HTTPS for any public deployment, because the access key is sent at login

## Install

These examples use `/var/www/vault` for the code and `/var/lib/vault` for data. The data folder **must be outside the web root**. The app returns a 500 error and logs the reason if it is not.

```bash
sudo mkdir -p /var/www/vault /var/lib/vault
sudo cp -r *.php app.css app.js favicon.svg fonts /var/www/vault/
sudo chown www-data /var/lib/vault
sudo chmod 700 /var/lib/vault
```

### Apache

```apache
<VirtualHost *:80>
    DocumentRoot /var/www/vault
    SetEnv VAULT_DATA_DIR /var/lib/vault
    php_admin_value upload_max_filesize 100M
    php_admin_value post_max_size 110M

    <Directory /var/www/vault>
        AllowOverride None
        Require all granted
        DirectoryIndex index.php
    </Directory>
</VirtualHost>
```

### nginx with PHP-FPM

```nginx
server {
    listen 80;
    root /var/www/vault;
    index index.php;
    client_max_body_size 110M;

    location / {
        try_files $uri $uri/ =404;
    }

    location ~ \.php$ {
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param VAULT_DATA_DIR /var/lib/vault;
        fastcgi_param HTTPS $https if_not_empty;
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
    }
}
```

Set `upload_max_filesize` and `post_max_size` in the PHP-FPM `php.ini`, then restart PHP-FPM. Adjust the socket path to match your PHP version.

If `VAULT_DATA_DIR` is not set, the app uses a `vault_data` folder next to the code folder.

## Test locally with `php -S`

For trying the app on your own computer only. PHP's built-in server is not safe for real hosting. Run these from the project folder.

Linux or macOS:

```bash
VAULT_DATA_DIR=/tmp/stowkey-data PHP_CLI_SERVER_WORKERS=4 php -d upload_max_filesize=100M -d post_max_size=110M -S 127.0.0.1:8000
```

Windows PowerShell:

```powershell
$env:VAULT_DATA_DIR = "$env:TEMP\stowkey-data"
php -d upload_max_filesize=100M -d post_max_size=110M -S 127.0.0.1:8000
```

Then open <http://127.0.0.1:8000>. `VAULT_DATA_DIR` must be outside the project folder, and any setting from the Configuration section can be added the same way. For example, use `VAULT_REG_PER_IP_HOUR=1000` to avoid hitting the new-key limit while testing.

## Tests

```bash
php tests/run.php
```

It needs the same extensions as the app plus `curl`. It checks the encryption directly, then starts PHP's built-in server with a throwaway data folder and runs every flow: getting and saving a key, upload, download, rename, Trash, Empty Trash, logout, login, and refusing forged requests and changed files.

## Configuration

These limits are constants at the top of `lib.php`:

| Constant | Default | Purpose |
|---|---|---|
| `VAULT_QUOTA_BYTES` | 1 GiB | Storage per user, including trash |
| `VAULT_IDLE_SECONDS` | 1800 | Log users out after this much inactivity |
| `VAULT_MIN_FREE_BYTES` | 1 GiB | Uploads stop when free disk falls below this |
| `VAULT_REG_PER_IP_HOUR` | 5 | New keys per IP address (or IPv6 /64) each hour |
| `VAULT_REG_GLOBAL_HOUR` | 100 | New keys across the whole site each hour |
| `VAULT_CHUNK_BYTES` | 1 MiB | Encryption chunk size. Do not change once files exist |

`VAULT_QUOTA_BYTES`, `VAULT_IDLE_SECONDS` and the two registration limits can also be set with environment variables of the same name.

The browser checks file sizes before uploading, but that is only for convenience. The server still enforces the quota. To reject oversized uploads as early as possible, also set `LimitRequestBody` on Apache or `client_max_body_size` on nginx.

For a public demo, lower the storage limits, for example `VAULT_QUOTA_BYTES=104857600` (100 MiB) and `VAULT_REG_GLOBAL_HOUR=20`.

## Backups

Back up `vault.db` and the `files/` folder together, from the data folder. Stop the web server first, or copy the database with SQLite's `.backup` command.

## Security model

- The database stores only a one-way hash of each access key.
- Keys are derived from the access key with HKDF. Files use XChaCha20-Poly1305 through libsodium's secretstream, and filenames use `crypto_secretbox`.
- Stolen files and databases cannot be decrypted without the access keys.
- Registration limits use a salted hash of the client address, kept for one hour. Raw addresses are not stored.
- The Content-Security-Policy allows scripts only from this site, with no inline scripts.
- Forms use CSRF tokens, and session cookies are `HttpOnly` and `SameSite=Lax`, plus `Secure` over HTTPS.

Known limits:

- While a user is logged in, their derived key is in a session file in the private data folder. A newly created access key also stays there until the user confirms they saved it or the session times out. Someone who controls the running server can read files of active users or capture keys at login.
- File sizes, upload times and the number of files per user are not encrypted.
- Disk can still be filled by many accounts. When free space runs out, uploads stop for everyone.
- Registration limits slow abuse but cannot stop an attacker with many IP addresses. The site-wide limit caps growth, but such an attacker could use it up and block new keys for an hour.
- The HKDF labels in `lib.php` must not change once data exists, or existing files become unreadable.

## The key family

Small private tools. One key each, no accounts, nothing to sign up for.

| Tool | What it does | Needs a server? |
|---|---|---|
| [Sealkey](https://github.com/XhienLee/sealkey) | Lock a file with a few words, open it later | No |
| [Stowkey](https://github.com/XhienLee/stowkey) | Private online file storage, one key | Yes (PHP) |
| [Sendkey](https://github.com/XhienLee/sendkey) | Send a file through a link that works once | Yes (PHP + SQLite) |
| [Dropkey](https://github.com/XhienLee/dropkey) | A link anyone can use to send *you* a file privately | Yes (PHP + SQLite) |
| [Stashkey](https://github.com/XhienLee/stashkey) | Private notes you open with 6 words | Yes (PHP + SQLite) |
| [Stampkey](https://github.com/XhienLee/stampkey) | Prove a file is yours and unchanged | No |

## License

MIT. See `LICENSE`.
