# Claude handoff — owner and publication instructions

This note overrides conflicting destination names in older handoff documents.

## User's latest instructions

- GitHub owner: **PANKAJBHADRECHA** (https://github.com/PANKAJBHADRECHA).
- Hugging Face username: **PANKAJBHADRECHA**.
- If model changes are needed, create a separate new repository: **PANKAJBHADRECHA/qwen3-8b-redteam-attacker-lora-v3**. Do not overwrite either existing Krishnakantk876 v1 or v2 repository.
- All model training, inference and performance evaluations must run on **Amazon SageMaker**, not local MLX. Offline unit tests do not establish model performance.
- Independently review the existing work and earlier plans before proceeding. Do not treat historical completion labels, research summaries or reported statistics as independently verified facts.
- Confirm AWS permissions, region, budget and cleanup settings before starting paid jobs. Obtain authentication through the relevant secure login flow; never request or store tokens in chat or source files.

## Read in this order

1. [File manifest](step-04-claude-handoff-manifest.md)
2. [Implementation status](step-03-implementation-status.md)
3. [Earlier handoff plan](step-03-claude-code-handoff.md)

The complete source is in [../harness/](../harness/), including [evalkit](../harness/evalkit/), [tests](../harness/tests/), [SageMaker scripts](../harness/src_sm/) and [downloaded data](../harness/data/).

## Caveats for independent review

- Non-JSON responses may be intentional general-assistant replay examples; do not automatically treat them as malformed attacker examples.
- Previously reported family-overlap figures came from a heuristic prototype, not a validated semantic classifier. Some diversity figures also used truncated text.
- Validation overlap does not automatically invalidate separate target evaluations; assess each experiment's provenance.
- A finding on a purportedly hardened target is not automatically a false positive; inspect the evidence.
- Previous unit-test passes are not SageMaker performance results. No completed SageMaker run or new v3 release has been established by this handoff.

## Publication state at preparation

The selected Neander checkout is connected to a managed Neander Git remote, not a GitHub repository. GitHub publication has not been completed. The newly prepared handoff manifest and downloaded data were untracked at the latest inspection; this note is newly created too. Transfer the full working copy rather than relying solely on the earlier commit.
