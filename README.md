# Secure File Vault

A web app that keeps files private. Built with Python and Flask for an Information Security lab project.

![My files](documents/screenshots/09-files.png)

## What it does

| Feature | How it works |
|---|---|
| Strong login | Passwords hashed with bcrypt, plus a 6-digit code from your phone (TOTP) |
| Lockout | 5 wrong tries lock the account for 15 minutes |
| Encryption | AES-256-GCM with a new random key for every file |
| Access control | Only the owner and people they choose can download a file |
| Tamper check | A changed file is detected and blocked |
| Audit log | Every important action is recorded with the time and device, and edits to the log are detected |
| Your account | Edit your username, change your password, make new recovery codes or delete your account and files |
| Web protection | CSRF tokens, safe SQL queries, escaped output and a strict Content Security Policy |

## Run it on Windows

1. Install Python 3.11 or newer.
2. Double-click `START.bat`. The first run needs internet.
3. Open http://127.0.0.1:5000

Or, in a terminal:

```
python -m pip install -r requirements.txt
python app.py
```

## Run the tests

After the first run of `START.bat`:

```
.venv\Scripts\python -m unittest discover -s tests -v
```

## Files

| File | What is inside |
|---|---|
| `app.py` | Starts the app and connects the parts |
| `config.py` | Settings and limits |
| `crypto_utils.py` | All encryption, hashing and keys |
| `auth.py` | Sign up, login, 2FA, recovery codes, account |
| `files.py` | Upload, download, share, delete, inspect |
| `audit.py` | Audit log |
| `security.py` | Sessions, CSRF, lockout, security headers |
| `database.py` | Database tables and safe queries |
| `templates/`, `static/` | Pages, styling and browser code |
| `data/` | Created when the app runs. Holds the database, keys and encrypted files. Never uploaded to GitHub |

## Known limits

- The server holds the master key, so someone who takes over the **whole** server, including `data/master.key`, could decrypt files. A larger system would keep this key in a separate key service.
- If `data/master.key` is lost, the files cannot be recovered.
- Anyone who knows a username can lock that account for 15 minutes by entering wrong passwords.
- This is a student project and has not had a professional security audit. Use sample files only.

Fonts: Schibsted Grotesk and IBM Plex Mono, both under the SIL Open Font License.
