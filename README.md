# Clientbox

**A private place to swap files with each of your clients. No accounts, no passwords, no email attachments.**

Make a secret link for a client and send it to them. When they open it, they see the files you shared and can send you files back. Every file is stored encrypted. You get an email when a client sends something.

It is a small PHP program you run on your own hosting, so your files stay with you.

<p align="center">
  <img src="docs/desktop.png" alt="The page a client sees in Clientbox" width="560">
  <img src="docs/phone.png" alt="The page a client sees in Clientbox on a phone" width="200">
</p>

> **No ready-made website yet.** This is the code for the tool. To use it, someone runs it on a web host that supports PHP. If you are not technical, ask a friend or your hosting company, or follow "Run it" below.

## What is it good for?

- Collecting documents from clients: ID scans, tax papers, signed contracts, photos
- Sending clients invoices, designs or deliverables without huge email attachments
- Keeping each client's files in one place, apart from everyone else's

## How to use it

**You (the owner)**
1. Your host sets it up once (see "Run it"). Open **admin.php** and log in.
2. Add a client. Clientbox shows their secret link **once**. Copy it and send it to them.
3. To share a file, open the client and choose **Share files**.
4. Add your email under **Settings** to be told when a client uploads something.

**Your client**
1. Opens their link. No sign-up.
2. Downloads what you shared, or chooses files and presses **Send**.

Lost the link or shared it by mistake? Press **Make a new link**. The old one stops working at once. You can also give a link an end date.

## Is it safe? What can it not do?

- **Each client sees only their own files.** Their link is long and random and can't be guessed.
- **Files are encrypted on the server's disk.** A stolen disk or backup doesn't reveal the files. Someone who controls the running server could still reach them, so use hosting you trust.
- **Anyone with the link can get in.** Treat it like a password: send it privately and make a new one if it leaks.
- Clients can't delete anything, so they can't lose your files by mistake.
- Limits: 50 MB per file and 500 MB per client by default (the host can change them).
- Files are always sent as downloads and never opened in the browser, so a harmful file can't run on your site.
- It does not scan files for viruses.
- Notification emails come from the server's own mail. If they land in spam, set `CLIENTBOX_MAIL_FROM`.

## Questions

**Does my client need an account?** No, only their link.
**Can I see when they opened it?** Yes, "last opened" is shown for each client.
**Can I use my own company name?** Yes, under Settings. Clients see it at the top of their page.

---

## For developers

### How it works

- `portal.php?t=<token>` is the client page. Tokens are 128-bit random hex; only a SHA-256 hash is stored. Unknown, expired and malformed tokens all get the same 404 page, with a rate limit on tries.
- `admin.php` is the owner's side: clients, files in both directions, new links, settings. No JavaScript anywhere, strict CSP, CSRF tokens, login throttling (5 wrong tries per 15 minutes).
- **Storage:** each file gets a random name under `<data>/files/`, encrypted with XChaCha20-Poly1305 secretstream in 1 MiB pieces. The key is derived per file from a secret in the data folder and the file's stored name, which is also the authenticated data, so a file copied to another name fails. A changed, cut or reordered file is caught: the first piece is checked before any header is sent; a change in a later piece aborts the transfer.
- Names are cleaned (paths, control and special characters removed, 120 characters, duplicates numbered). Downloads are `application/octet-stream`, `Content-Disposition: attachment`, `nosniff` and a sandbox CSP.
- `core.php` holds the shared basics: data folder, SQLite, CSRF, admin login, rate limits, mail and the page frame.

### Run it

Needs PHP 8.1+ with `sodium` and `pdo_sqlite`. On your own computer:

```bash
export CLIENTBOX_DATA_DIR=/tmp/clientbox-data
export CLIENTBOX_MAIL_LOG=/tmp/clientbox-mail.log   # optional: write emails to a file instead of sending
php admin-password.php
php -d upload_max_filesize=60M -d post_max_size=70M -S 127.0.0.1:8800
```

Open <http://127.0.0.1:8800/admin.php>. For real hosting use Apache or nginx with PHP-FPM and **HTTPS**. Keep `CLIENTBOX_DATA_DIR` **outside the web root** (the app refuses to run otherwise) and allow bodies a bit larger than the file limit (`upload_max_filesize`, `post_max_size`, `client_max_body_size`). Back up the whole data folder: files, database and the `secret` file together. Without `secret` the files cannot be opened.

| Setting (environment variable) | Default | Meaning |
|---|---|---|
| `CLIENTBOX_DATA_DIR` | `clientbox_data` next to the repo folder | Database, secret and encrypted files |
| `CLIENTBOX_MAX_FILE_MB` | 50 | Largest single file |
| `CLIENTBOX_QUOTA_MB` | 500 | Space per client |
| `CLIENTBOX_MAIL_FROM` | server default | From address for notifications |
| `CLIENTBOX_MAIL_LOG` | off | File to write emails to instead of sending (for testing) |

### Tests

```bash
php tests/run.php
```

49 checks: encryption (every size around the 1 MiB piece edge, tampering, truncation, dropped last piece, copy to another name, nothing readable on disk), names, links (hashing, expiry, new links), the client page (headers, uploads, limits, downloads, isolation between clients), email notices, and the owner's side (login, CSRF, share, delete, new links, settings).

## Need help setting it up?

Made by Ninth Life Labs. Need a custom website, a web app, or a basic security check of your site? Get in touch:

[![Facebook](https://img.shields.io/badge/Facebook-Ninth%20Life%20Labs-1877F2?style=for-the-badge&logo=facebook&logoColor=white)](https://www.facebook.com/profile.php?id=61596408329725)
[![Email](https://img.shields.io/badge/Email-team.ninthlifelabs%40gmail.com-EA4335?style=for-the-badge&logo=gmail&logoColor=white)](mailto:team.ninthlifelabs@gmail.com)

## More tools

**Everyday tools from Ninth Life Labs** (small PHP programs you run on your own hosting)

| Tool | What it does |
|---|---|
| [Sitecheck](https://github.com/XhienLee/sitecheck) | Check a website's security and get a plain-English report |
| [Upcheck](https://github.com/XhienLee/upcheck) | Uptime monitor with a public status page and email alerts |
| [Formbox](https://github.com/XhienLee/formbox) | Contact forms for static websites, with spam filtering |
| [Clientbox](https://github.com/XhienLee/clientbox) | A private place to swap files with each client |

**The key family** (private tools with one key each, no accounts)

| Tool | What it does | Needs a server? |
|---|---|---|
| [Sealkey](https://github.com/XhienLee/sealkey) | Lock a file with a few words, open it later | No |
| [Stowkey](https://github.com/XhienLee/stowkey) | Private online file storage, one key | Yes (PHP) |
| [Sendkey](https://github.com/XhienLee/sendkey) | Send a file through a link that works once | Yes (PHP + SQLite) |
| [Dropkey](https://github.com/XhienLee/dropkey) | A link anyone can use to send *you* a file privately | Yes (PHP + SQLite) |
| [Stashkey](https://github.com/XhienLee/stashkey) | Private notes you open with 6 words | Yes (PHP + SQLite) |
| [Stampkey](https://github.com/XhienLee/stampkey) | Prove a file is yours and unchanged | No |

## Credits

Fonts: Bricolage Grotesque, DM Sans and DM Mono (SIL Open Font License 1.1, in `fonts/`). MIT licensed, free to use and change.
