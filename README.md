# CLF-C02 Study Hub

Live: https://clf-c02-study-hub.atomicapp.workers.dev/

Study app for the AWS Certified Cloud Practitioner (CLF-C02) exam: practice quizzes, a timed 65-question mock exam, flashcards, and weak-spot charts. It installs on a phone as a PWA, and signed-in progress syncs through Cognito and Cloudflare D1.

- `public/`: the app (static files served by the Worker)
- `src/worker.js`: the `/api/progress` sync API and Cognito token check
- `wrangler.jsonc`: Worker config (D1 binding, Cognito settings)
- `schema.sql`: D1 table
- `checkpoints/`: what changed in each version, and why

Deploys automatically to Cloudflare Workers on every push to `main`.
