# Upload MiniSOC to GitHub

Install [Git](https://git-scm.com/download/win). Open the `MiniSOC` folder in VS Code, open a terminal
(**Ctrl + `**) and first edit the **Author** table in `README.md` and the name in `LICENSE`.

Set your identity once (skip if already done):

```bash
git config --global user.name "Your Name"
git config --global user.email "you@example.com"
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with your own repository, e.g. `https://github.com/USERNAME/MiniSOC.git`.

## A. Empty repository (no README, no license)

```bash
git init
git add .
git commit -m "Initial commit: MiniSOC SOC Analyst Project"
git branch -M main
git remote add origin YOUR_GITHUB_REPOSITORY_URL
git push -u origin main
```

## B. Repository that already has files

Do not force push. Copy MiniSOC into a clone of your repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL my-repo
```

Copy **everything inside** the `MiniSOC` folder (including `.gitignore`, `.gitattributes`, `.streamlit`
and `.vscode`) into `my-repo`. Files with the same name, such as `README.md`, will be replaced. Then:

```bash
cd my-repo
git add .
git commit -m "Add MiniSOC SOC Analyst Project"
git push
```

## After pushing
Open the repository page and scroll the README: the banner, GIFs and screenshots should appear.
Clicking the video thumbnail opens `media/demo.mp4`; if GitHub does not play it there, use **View raw**
to download it. For a player inside the README, edit `README.md` on github.com and drag `demo.mp4`
into the editor.

| Problem | Fix |
|---|---|
| `remote origin already exists` | `git remote set-url origin YOUR_GITHUB_REPOSITORY_URL` |
| `rejected ... fetch first` | The repository is not empty: use method B |
| Images missing | Check that the `media` and `assets` folders were pushed |
