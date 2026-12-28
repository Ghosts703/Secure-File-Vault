# Class demo and viva preparation

## Before class

- [ ] Create three accounts on the live site: `ali`, `sara` and `bilal`. Add each one to your authenticator app.
- [ ] Keep each account's recovery codes somewhere safe, in case your phone dies.
- [ ] Log in as `ali` in one browser, `sara` in a private window and `bilal` in a second browser. You are logged out after 20 minutes without activity.
- [ ] Have a small `.txt` file ready. Text files show best on the Inspect page.
- [ ] Record your screen once as a backup.

## Demo, about 5 minutes

1. **Login:** as a logged-out user, type a wrong password. Show "4 tries left". Then log in correctly with the phone code.
2. **Upload:** add the text file and point out the encryption steps.
3. **Inspect:** show the readable file beside the scrambled data on the server.
4. **Share:** share it with `sara`. Download it from her window.
5. **Denied:** as `ali`, right-click **Download** and copy the link. Paste it in Bilal's window to show "Access denied".
6. **Attack:** as `ali`, open Inspect and click **Change one byte**. Click **Download** to show "File blocked". Then click **Undo the change**.
7. **Audit log:** show the denied attempt and the tampering in red.

## Likely viva questions

**What problem does your project solve?**
Files stored in plain form can be read or changed by anyone who reaches the server. Our app encrypts them, controls who can open them and detects changes.

**How does it cover the CIA triad?**
Confidentiality: AES-256 encryption and access control. Integrity: AES-GCM tags and SHA-256 fingerprints. Availability: storage limits and recovery codes help, but we don't have automatic backups, so this is the weakest part.

**Why AES-256-GCM?**
It is fast, widely trusted, and does two jobs: it hides the data and detects changes.

**Why does each file have its own key?**
If one file key leaked, the other files would stay safe. Each file key is encrypted with a key made from the master key.

**Where is the master key?**
In `data/master.key` on the server. It isn't in the code or on GitHub. Its weakness is that someone who takes over the whole server could read it. A bigger system would use a separate key service.

**Is this end-to-end encryption?**
No. The server encrypts and decrypts the files, so the server must be trusted.

**What is the difference between hashing and encryption?**
Encryption can be reversed with a key. Hashing cannot be reversed. We encrypt files because we need them back, and hash passwords because we only need to compare them.

**Why bcrypt and not SHA-256 for passwords?**
SHA-256 is very fast, which helps an attacker guess. bcrypt is slow on purpose and adds a random salt, so equal passwords have different hashes.

**How does the 6-digit code work?**
The server and phone share a secret from the QR code. Both combine it with the current time to make the same code every 30 seconds. This is called TOTP. Each code works only once here.

**How do you stop SQL injection?**
Every query uses `?` placeholders, so input is treated as data and never as SQL.

**How do you stop XSS?**
Flask's templates escape user text, and the Content Security Policy blocks scripts that aren't ours.

**What is CSRF and how do you stop it?**
Another site tricks your browser into sending a request while you're logged in. Every form carries a secret token that another site can't know.

**How do you know the audit log wasn't edited?**
Each row has an HMAC that includes the previous row's HMAC. Changing a row breaks the chain. One limit: deleting only the newest rows would not be noticed.

**What would you improve?**
End-to-end encryption, automatic backups, a separate key service, virus scanning and a mobile app.

**Did you use AI?**
Answer truthfully. For example: "Yes, I used an AI assistant to help build it, and I can explain how it works." Follow your course's rules on this.
