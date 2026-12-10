# Contributing to cuashield

## Local setup

Requires Node.js 20+ and npm 10+.

```bash
npm install
npm run build
npm test
```

## Running browser exploit tests

Playwright tests launch headless Chromium and verify the Next.js interactive lab:

```bash
npx playwright install chromium
npm run test:e2e
```

## Code conventions

- Keep `@cuashield/dom-scanner` free of runtime dependencies so the browser probe stays self-contained.
- Add unit tests in `tests/unit/` for any new contrast, Unicode, or semantic heuristic rule.
- Add a headless Playwright reproduction in `tests/e2e/` for any new DOM or clickjacking vector.
- Run `npm run typecheck`, `npm test`, and `npm run build` before opening a pull request.
