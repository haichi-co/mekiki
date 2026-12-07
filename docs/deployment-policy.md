# Deployment policy v1

The canonical structural contract is [deployment-policy.schema.json](../schemas/deployment-policy.schema.json). The executable validator directly consumes the supported schema vocabulary; it additionally rejects duplicate account IDs and duplicate operator IDs even if other fields differ (a cross-item constraint not expressible by ordinary uniqueItems). Unknown schema versions and unknown properties fail closed. The [example](../examples/deployment-policy.json) is deliberately disabled and empty.

- schemaVersion is 1; enabled, accounts and operators are required. No credentials or runtime commands are accepted.
- IDs are positive canonical decimal strings, never floating-point numbers or logins. Account and operator entries require explicit enabled flags. Each list has unique IDs.
- Missing or disabled account/operator denies access. A disabled policy denies everything. The caller must independently verify identities and GitHub installation grants. An omitted repositoryIds restricts nothing beyond the installation; an empty list denies all repositories. A listed ID never expands the installation.
- defaultProfiles is an optional ordered list of unique lower-case kebab-case identifiers. Profile existence and inheritance are resolved separately by the trusted profile resolver.
- allowedDispositions defaults to COMMENT only when omitted. An explicit empty list prohibits publication; otherwise only listed native dispositions may be published. APPROVE and REQUEST_CHANGES must be explicitly present. Neither profiles nor PR contents can grant publication authority.

The local loader in src/load-policy.mjs returns a structurally and semantically validated policy or a controlled PolicyError code. Missing/unreadable files, invalid JSON and invalid policy never cause a permissive fallback. It does not retrieve remote policy, verify freshness, authenticate GitHub or execute reviews. The filesystem boundary is small ESM JavaScript; the typed policy implementation runs natively.

External consumers should pin a reviewed source commit containing the schema and validator, and validate both structure and unique-ID semantics before delivering an atomic local file. No actual deployment configuration belongs in this repository. Refresh, snapshot age, authorization rechecks and delivery credentials are deployment/integration responsibilities.
