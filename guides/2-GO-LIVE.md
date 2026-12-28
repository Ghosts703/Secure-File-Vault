# Put the app online with PythonAnywhere

Do the GitHub guide first. PythonAnywhere is used because its free plan runs Flask, needs no payment card and keeps your files. Menus may look slightly different from this guide.

In every step, replace `yourusername` with your **PythonAnywhere** username, and `YOUR-USERNAME` with your **GitHub** username.

## 1. Create an account

Go to https://www.pythonanywhere.com and create a free **Beginner** account. Your username becomes your web address: `yourusername.pythonanywhere.com`.

## 2. Copy the code from GitHub

On the **Consoles** tab, open a **Bash** console and run these one at a time:

```
git clone https://github.com/YOUR-USERNAME/secure-file-vault.git
mkvirtualenv vault --python=python3.13
pip install -r ~/secure-file-vault/requirements.txt
```

Wait for the last command to finish.

## 3. Create the web app

1. Open the **Web** tab and click **Add a new web app**.
2. Choose **Manual configuration**, not Flask.
3. Choose **Python 3.13**.

## 4. Connect your code

Still on the **Web** tab:

1. Under **Virtualenv**, enter `vault`.
2. Under **Code**, click the **WSGI configuration file** link. Delete everything in it.
3. Paste in everything from `pythonanywhere_wsgi.py`. Change `yourusername` on the line near the top.
4. Click **Save**.

## 5. Turn on HTTPS and start

1. On the **Web** tab, under **Security**, turn on **Force HTTPS**.
2. Click the green **Reload** button.
3. Open `https://yourusername.pythonanywhere.com`. You should see the login page.

The live site has its own empty database, so **create new accounts there**. Accounts from your PC won't work on it.

## 6. Check it

- Open the link on your phone using mobile data.
- Sign up, scan the QR code, upload a file and download it.

## Updating the live site later

After you push a change to GitHub, open a Bash console:

```
cd ~/secure-file-vault && git pull
```

Then click **Reload** on the Web tab.

## Good to know

- **The free site stops after one month unless you renew it.** Log in, open the Web tab and use the button that extends it.
- To stop strangers signing up after your demo, add this line to the WSGI file under the other `os.environ` lines, save and reload:
  ```
  os.environ["VAULT_ALLOW_REGISTRATION"] = "0"
  ```
- Never delete the `vault-data` folder. It holds the keys that unlock the files.

## If you see an error page

On the **Web** tab, open the **Error log** and read the last lines.

| Error | Likely fix |
|---|---|
| `No module named 'app'` | The username or folder name in the WSGI file is wrong |
| `No module named 'flask'` | The Virtualenv box is empty, or step 2 didn't finish |
| `This form expired` when logging in | Use the `https://` address, not `http://` |
