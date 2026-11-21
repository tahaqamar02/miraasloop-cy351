# Publish the local Git repo to GitHub (required by Phase 0)

The zip contains a real Git repository with `main`, `vulnerable`, and `hardened` branches **locally**. There is no fake remote or placeholder URL claimed as real.

1. Sign in at https://github.com/new and create `miraasloop-cy351` with **Private** selected. Keep it empty: do not generate a README, license or `.gitignore` on GitHub.
2. Unzip the delivered repository. Use a shell in its root.
3. Confirm the local branches: `git branch` (switch to each if necessary).
4. Add the actual remote and push:

```bash
git remote add origin https://github.com/YOUR-USERNAME/miraasloop-cy351.git
git push -u origin main
git push -u origin vulnerable
git push -u origin hardened
```

Alternatively, use an authenticated `gh repo create miraasloop-cy351 --private --source=. --remote=origin --push` followed by pushes of the other two branches.

5. Verify GitHub shows the repo as **Private** and all three branches in the branch selector.
6. Invite Shaheer, Taha and the authorized instructor as collaborators. Do not post the private repository to public forums.
7. Paste the **real** repo URL in the Scope Pack submission or update the provided PDF line (the provided PDF intentionally shows it as pending until publication).
8. Make a real follow-up commit by the team documenting any edits to this planning draft; do not fabricate authorship or back-date commits.

GitHub documentation: https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
