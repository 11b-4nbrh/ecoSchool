# Eco School

## Local

```sh
npm install
npm start
```

Open `http://localhost:4173/eco_school_app.html` and `http://localhost:4173/admin.html`.

## Deploy

The included `render.yaml` deploys the Express backend and static app together. Set `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, and `ADMIN_BOOTSTRAP_SECRET` in the hosting environment.

Generate VAPID keys:

```sh
npx web-push generate-vapid-keys
```

Bootstrap the first admin:

```sh
curl -X POST https://YOUR-DOMAIN/api/admin/bootstrap \
  -H 'Content-Type: application/json' \
  -d '{"secret":"ADMIN_BOOTSTRAP_SECRET","name":"Admin","schoolName":"School","className":"Admin","password":"strong-password"}'
```

Admin behavior:

- Pending submissions appear in `/admin.html`.
- The admin can approve or reject media submissions.
- Approval awards the submission's category XP.
- Verification only awards 2 XP once per submission per verifier.
- Repeated media hashes are rejected.
- 24/7 reminders require VAPID keys and HTTPS.
