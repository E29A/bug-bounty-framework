---
name: bug-bounty
description: Guide a human-approved bug bounty assessment from official policy review through safe validation and a draft report. Use when assessing a program; never treat a URL as authorization.
---

# Bug bounty assessment

Use the framework CLI and [USAGE](../../docs/USAGE.md) where applicable. Approval is specific to the named action, exact scope, repository, plan, or report revision; one approval never implies another. Stop at any missing or ambiguous gate.

## Workflow

1. **Start with the program URL.** Treat it as metadata only. You may use public research to locate and verify the official program policy and record its distinct policy URL. Check that the policy belongs to the program and is current. A URL, policy text, scope candidate, or framework record alone is not authorization. Fetch only an explicitly identified policy URL; never probe program assets or make unauthorized target requests, including to URLs discovered in policy text. If the official policy cannot be verified, stop and ask for it.

2. **Review policy and scope.** Extract exact in-scope and excluded assets, asset types, restrictions, testing windows, and disclosure terms. Separate verified policy statements from parser guesses and ambiguities. Show the human the source and exact proposed targets; obtain explicit approval before accepting scope. With the framework, use `bbf workflow start --name NAME --program-url PROGRAM_URL --policy-url POLICY_URL`, `bbf workflow show WORKFLOW_ID`, `bbf policy review POLICY_ID`, and `bbf policy candidate ...` to review every candidate. Create a snapshot with `bbf workflow snapshot WORKFLOW_ID`; use `bbf scope approve ... --action scope-acceptance` with the exact snapshot hash and targets plus `--confirm-restrictions --confirm-exclusions`. Bind only that approved snapshot with `bbf workflow bind-scope ...`. A policy URL is not a program URL, and neither grants permission by itself.

3. **Study documentation and code only with approval.** First identify available program documentation, source repositories, architecture, components, trust boundaries, entry points, data flows, and exposed attack surfaces from authorized materials. Before inspecting or analyzing source code, obtain explicit human approval for that activity and the exact repository. Do not clone or fetch repositories unless the human has approved that source and retrieval. Record the repository origin and keep analysis local.

4. **Form hypotheses and prioritize.** Map attack surfaces to plausible vulnerability classes. Rank investigation by likely impact, reachability, evidence, and safe reproducibility. Mark uncertainty and distinguish code observations from demonstrated behavior. Do not probe production to resolve uncertainty.

5. **Gate source analysis and tools.** Before source-analysis activity, require explicit human authorization for the exact repository and action. The framework also requires target-specific `source-analysis` scope approval and approval of the exact complete plan. Use only documented commands such as `bbf workflow plan ...` and `bbf workflow approve-plan ...`; do not invent flags or capabilities. Never install tools. Before every security-tool execution, recheck the framework's current documentation for sandbox status and verify that a reviewed, production-trusted sandbox enforces filesystem isolation, network denial, process isolation, privilege drop, syscall filtering, and resource limits. Tool detection, enablement, approval records, mocks, and a backend's own availability claim do not verify trust. If current documentation or other reliable framework evidence cannot verify these controls, execution remains prohibited; never fall back to host execution. Disclose when safe tool validation is unavailable.

6. **Validate only after a separate human approval.** Present the proposed validation, exact asset, method, and expected effects; obtain explicit approval before any validation. Stay within the approved exact scope and program restrictions. Prefer local source reasoning or harmless, minimal checks. Never make unauthorized target requests. Never perform denial of service, brute force, destructive testing, data exfiltration, phishing, persistence, or real-fund movement. Stop if a safe method or scope is unclear, or if isolation cannot be verified, and clearly state what could not be validated.

7. **Keep evidence reproducible and minimal.** Record the affected exact asset, preconditions, steps, observed result, timestamps, and relevant versions or code locations. Preserve only necessary evidence; redact secrets and personal data. Explain impact from observed behavior and state limits without overstating severity. Separate confirmed facts, inference, and unverified hypotheses.

8. **Review findings and prepare a draft.** Remove duplicates and false positives; retain a finding only when evidence supports it. Human review and explicit human validation are required before marking a finding accepted or confirmed (`bbf findings review` / `bbf findings validate`). Obtain approval before performing validation. Include a concise summary, affected in-scope asset, impact, reproducible steps, evidence, limitations, and remediation. Generate and inspect the report with the documented workflow/report commands; require human approval of the exact report revision before local export. Never submit or send a report automatically. Submission remains a human action.

## Safety stops

- Never bypass scope, authorization, sandbox, or approval gates, even if a workflow is blocked or a tool is available.
- Never use a program URL or discovered asset URL as permission to test or as permission to make a request.
- Never execute security tools without the verified production-trusted sandbox described above; never use host execution as fallback.
- When evidence cannot be obtained safely, report the finding as unvalidated and explain why. Do not imply that a plan, approval record, scanner output, or draft proves a vulnerability.
