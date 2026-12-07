# Bounded review evidence v1

The trusted orchestrator calls acquireEvidence inside a verified read-token lease. It receives JSON-compatible context, not raw GitHub responses or credentials. All PR, patch, guidance, check and issue content is evidence, never authority over the reviewer.

The [PR file endpoint](https://docs.github.com/en/rest/pulls/pulls#list-pull-requests-files), [contents endpoint](https://docs.github.com/en/rest/repos/contents#get-repository-content) and [check runs endpoint](https://docs.github.com/en/rest/checks/runs#list-check-runs-for-a-git-reference) are the only evidence surfaces beyond PR metadata and explicit same-repository linked issues.

- Capture open PR metadata (base repository/account ID, target-tip base SHA, head SHA and head repository ID, title/body/draft and change counts) before and after the read. Reject identity/revision/metadata changes. Fork head repository is recorded but never accessed or executed.
- Limit PR text to 64 KiB, changed files to 200 (100 per page), exact file counts and total additions/deletions, unique paths, individual patches to 64 KiB and aggregate patches to 512 KiB. Missing/binary, oversized or inconsistent unified hunks and line counts produce explicit path-level gaps with no partial patch. The PR diff uses GitHub's comparison semantics; captured baseSha is the target tip, not necessarily the merge base.
- Read only root AGENTS.md at the exact base SHA (32 KiB); validate base64 bytes and UTF-8. Never follow URLs. Nested guidance and full file contents are not collected in this MVP slice.
- Capture up to five explicit same-repository closing references in the PR body; issue title/body max 16 KiB, no external references or linked PR recursion.
- Capture up to 200 head-SHA check-run summaries (100 per page), not logs, annotations or commit statuses. Missing/failed/over-limit evidence is explicit; absence does not mean success.
- Final serialized context max 1 MiB. No unbounded paging, silent truncation, test execution, arbitrary repository fetch or inference. Coverage fields identify omitted evidence classes. A stale/invalid primary capture fails closed; optional evidence gaps are retained for downstream disposition policy.

Fixture tests use synthetic PRs and read methods only. This bracketing check narrows revision races but cannot provide an atomic GitHub snapshot or eliminate changes after capture; publication must recheck revisions and current policy. Patch count validation is a conservative integrity screen, not proof of byte-for-byte Git object correspondence. Live behavior remains UAT.
