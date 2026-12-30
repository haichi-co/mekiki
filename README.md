# Mekiki

Mekiki is a planned self-hostable GitHub App for evidence-gated pull request reviews with optional composable profiles. The public source is independent of private deployment configuration.

## Status

Development baseline and external policy contract only. No App registration, review execution, installation credentials, or production configuration is provided yet. The MVP scope is tracked in [#1](https://github.com/haichi-co/mekiki/issues/1).

## Development

Use Node.js 24 and the toolchain pinned for CI in .node-version (24.23.0, bundled npm 11.21.3). No transpilation or runtime dependencies are required. TypeScript is a development-only checker.

```sh
npm ci
npm run check
npm test
npm run validate
```

npm run validate combines strict no-emit checking and the native TypeScript smoke test. The lockfile fixes the installed dependency and integrity; .npmrc sets a seven-day minimum release age for dependency resolution, strict engines and disabled lifecycle scripts. The release-age setting is not a substitute for reviewing changes to a committed lockfile. CI verifies the bundled npm version and the release-age configuration.

## Review profiles

See [review instructions and profile composition](docs/review-profiles.md) for the offline resolver and trust boundaries, and [review envelopes](docs/review-envelope.md) for the provider-neutral request and strict result contract.

## Deployment policy

See [the versioned policy contract](docs/deployment-policy.md) and [inert example](examples/deployment-policy.json). The application does not include actual deployment configuration.

## Development governance

See [AGENTS.md](AGENTS.md) and the [shared Haichi onboarding guidance](https://github.com/haichi-co/.github/blob/main/knowledge/repository-bootstrap.md). Use reviewed PRs and never include private deployment data or keys in public source, issues, or logs.

## License

MIT; see [LICENSE](LICENSE). Imported materials require separate provenance and compatibility review. No existing private application code or review instructions are included in this baseline.
