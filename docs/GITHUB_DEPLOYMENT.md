# GitHub Repository & Pages Deployment

## 1. Repository Configuration

- Enable branch protection on `main` requiring status checks (`audit` and `build`) to pass before merge.
- Enable Dependabot alerts and secret scanning in repository Security settings.
- Never commit `.env` files, `.data/` SQLite runtime stores, or backend secrets.

## 2. Configure Non-Secret Pages Variables

Under **Settings → Secrets and variables → Actions → Variables**, add only public frontend values:
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_ANON_KEY`

Do **not** add `SUPABASE_SERVICE_ROLE_KEY`, provider secrets, or admin passwords to GitHub Pages build variables.

## 3. Deployment Flow

Push to `main` to trigger `.github/workflows/deploy-pages.yml`:
1. Runs `npm ci`
2. Runs TypeScript verification (`npm run lint`)
3. Runs the automated security and functional test suite (`npm test`)
4. Builds the static Vite output into `./dist`
5. Publishes to GitHub Pages
