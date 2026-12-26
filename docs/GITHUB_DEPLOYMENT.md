# GitHub Repository & Pages Deployment

## Deploy from a Branch (Recommended — No Actions Required)

The prebuilt static frontend bundle is committed inside `/docs/` with `.nojekyll` and relative asset paths (`./assets/...`).

1. Push the repository (including the `/docs/` folder) to `main`.
2. Open **Settings → Pages → Build and deployment**.
3. Set **Source** to **Deploy from a branch**.
4. Set **Branch** to **`main`** and folder to **`/docs`**, then click **Save**.
5. After ~1 minute, open `https://<username>.github.io/<repo>/` and hard-refresh (`Ctrl + Shift + R`).

Whenever you update frontend code later, rebuild the static Pages folder with:

```bash
npm run build:pages
```

## Security Settings

- Enable branch protection and Dependabot alerts in repository **Security** settings.
- Never commit `.env` files, `.data/` runtime stores, or backend secrets.
- Remember: GitHub Pages hosts static frontend files only. Backend API routes (`/api/*`) require a Node.js host or Supabase Edge Functions configured via `supabase/`.
