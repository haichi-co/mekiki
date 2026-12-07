# Review instructions and profiles

`resolveReviewProfiles({trustedDirectory, defaults, requested})` returns the mandatory base instructions and selected profiles; it does not call a model or execute or publish a review. All material is original Mekiki text derived from the public requirements in issue #23 and is licensed under the repository MIT license. No external instructions or code were imported.

The operator alone chooses an optional trusted host directory. Never derive it from a webhook, pull request, repository contents, or profile selection. Its files and directory must be controlled against untrusted modification throughout loading. The resolver discovers direct `.md` files, rejects symbolic links and duplicate IDs, and never treats an ID as a path. Bundled profiles are `strict`, `security`, and `architecture`. Every definition is validated, including unselected definitions.

Profiles are UTF-8 Markdown with exactly this frontmatter subset, one field per line, followed by a nonempty body:

```markdown
---
id: custom-review
version: 1
description: Optional plain text description
extends: [security, strict]
---

Focus on the relevant evidence.
```

`id` starts with a lowercase letter, uses lowercase letters, digits and single internal hyphens, and is at most 64 characters; the same rule applies to dependencies and selections. The policy schema currently permits longer default IDs, which this resolver rejects; operators must use IDs within this limit. `version` is a positive safe integer. `description` and `extends` are optional; descriptions are plain single-line text and the list uses the shown inline syntax (or `[]`). Quoting, other YAML types, comments, unknown fields and duplicate fields are unsupported. The limit is 64 profile files total, 16 KiB per file, 64 dependency levels, and 64 combined default/requested selections. Missing dependencies, cycles, invalid metadata, unknown selections, and duplicates fail closed.

The base is always first. Defaults are traversed in supplied order, then requests in supplied order; each dependency is visited depth-first in its listed order before its dependent and each ID appears once. Results contain exact UTF-8 file SHA-256 digests and versions; the base version is maintained by Mekiki. Keep these records with the eventual review request. Profile text adds review emphasis only: it is not an identity and cannot change authorization, execution, or publication. Those boundaries must be enforced by the host, not by text or this resolver. Prompt instructions cannot guarantee model behavior, and reviewed data remains untrusted.
