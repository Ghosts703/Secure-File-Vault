# Put the project on GitHub

**Git** is a program on your PC that saves versions of your project. **GitHub** is the website where you store a copy online.

| Word | Meaning |
|---|---|
| Repository (repo) | A project folder that Git watches |
| Add | Choose which changes go into the next save |
| Commit | Save a version, with a short note |
| Push | Send your saved versions to GitHub |
| Pull | Bring the newest version from GitHub to your PC |

## One-time setup

1. Open Command Prompt and check whether you have Git:
   ```
   git --version
   ```
   If you see an error, install it from https://git-scm.com/download/win (the default options are fine), then open Command Prompt again.
2. Tell Git who you are. This name and email appear on your commits, and are public if the repo is public. To hide your real email, use the "noreply" address shown on GitHub under **Settings > Emails**.
   ```
   git config --global user.name "Your Name"
   git config --global user.email "your-email"
   ```

## Create the repo on GitHub

1. Log in to github.com, click **+** at the top right, then **New repository**.
2. Name it `secure-file-vault`.
3. Choose **Public**. This makes the hosting steps simpler. The passwords and keys are not in the code.
4. Leave README, .gitignore and license **off**, because the project already has them.
5. Click **Create repository** and keep the page open.

## First upload

1. Open the **Project Buildup** folder in File Explorer. Click the address bar, type `cmd` and press Enter. Command Prompt opens in the right folder.
2. Run these one at a time:
   ```
   git init -b main
   git add .
   git status
   ```
3. **Stop and check the list.** You must NOT see `data/` or `.venv/`. If you do, don't continue.
4. Run these, with your own GitHub username in the link:
   ```
   git commit -m "First version of Secure File Vault"
   git remote add origin https://github.com/YOUR-USERNAME/secure-file-vault.git
   git push -u origin main
   ```
5. A browser window asks you to sign in to GitHub. Approve it.
6. Refresh the GitHub page. Your files are there.

## Every time you change something

```
git add .
git commit -m "Say what you changed"
git push
```

## If something goes wrong

| Message | Fix |
|---|---|
| `Author identity unknown` | Do step 2 of the one-time setup |
| `remote origin already exists` | `git remote set-url origin https://github.com/YOUR-USERNAME/secure-file-vault.git` |
| `Repository not found` | Check the username and repo name in the link |
| `nothing to commit` | Nothing has changed since your last commit. That's fine |
| `rejected ... fetch first` | Run `git pull --rebase`, then `git push` |

**Privacy:** a public repo can be seen by anyone. Once you add names and student IDs to the report and slides, they become public too if you push them. To leave those files out, add these two lines to `.gitignore` **before** your first `git add`:

```
documents/*.docx
documents/*.pptx
```
