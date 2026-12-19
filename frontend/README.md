# Guardian dashboard

React + Vite + Tailwind + shadcn/ui. Shows the account score, the stats, the fixes waiting for approval and the findings, read from the `findings` Lambda. The chat panel talks to the agent.

## Run it

```powershell
cd frontend
npm ci
copy .env.example .env.local   # then fill in the values
npm run dev                    # http://localhost:5173
```

With empty URLs the dashboard uses the fake data in `src/lib/fixtures.ts` and shows a "Demo" badge.

To point it at AWS, read the URL from the stack and put it in `.env.local`:

```powershell
aws cloudformation describe-stacks --stack-name cloudsentinel-data --region us-east-1 `
  --query "Stacks[0].Outputs[?OutputKey=='FindingsFunctionUrl'].OutputValue" --output text
```

```
VITE_FINDINGS_URL=https://<id>.lambda-url.us-east-1.on.aws/
VITE_SECRET_KEY=<the GuardianSecret used in sam deploy>
```

The secret ends up inside the JS bundle. Run the dashboard locally; do not publish the built site on a public URL.

## Checks

```powershell
npm test        # node --test: view helpers, fixtures vs findings-contract.json, stream parser
npm run lint
npm run build   # type check + static files in dist/
```

`src/lib/findings-contract.json` lists the keys of the `findings` response. `tests/test_findings.py` checks the Lambda against it and `src/lib/findings-view.test.ts` checks the fixtures, so a backend change that breaks the dashboard fails a test.
