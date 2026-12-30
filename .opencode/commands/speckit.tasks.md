---
description: Generate an actionable, dependency-ordered tasks.md for the feature based on available design artifacts.
---

## User Input

```text
$ARGUMENTS
```

Consider the user input before proceeding.

## Outline

1. Run `.specify/scripts/bash/setup-tasks.sh --json` from the repository root. Read `FEATURE_DIR`, `TASKS_TEMPLATE_CONTENT`, `TASKS_TEMPLATE`, and `AVAILABLE_DOCS`; use absolute paths for filesystem operations. Verify that the resolved feature directory is the intended target.

2. Read the required `plan.md` and `spec.md`. Read `data-model.md`, `contracts/`, `research.md`, `quickstart.md`, `.specify/memory/project-context.md`, and `.specify/memory/constitution.md` when present. Treat project context as constraints and background, not extra feature scope.

3. Organize work by user story and priority. Map requirements, contracts, entities, and constrained fields to the stories they support. Identify shared prerequisites and dependencies; keep stories independently implementable where possible.

4. Generate `tasks.md` from `TASKS_TEMPLATE_CONTENT`; use `TASKS_TEMPLATE` only if the script omits template content. Replace sample tasks with work required by the current design:
   - Keep setup feature-specific within the existing project. Do not initialize the project or recreate existing infrastructure.
   - Include shared prerequisites only when the feature needs them.
   - Create a phase for each user story, followed by polish and cross-cutting work.
   - Include exact file paths from the plan and current worktree.
   - Include story dependencies and useful parallel execution examples.

5. If `data-model.md` defines field constraints, cite each constrained `Entity.field` in at least one implementing task using `data-model.md`. Do not duplicate unchanged constraint prose; each citation must identify the exact field it supports.

## Task Rules

- Follow project policy, feature risk, and the explicit user request when deciding which tests and verification tasks are required. Do not omit necessary verification because the spec is silent.
- Use tracked C# tests under `qa/`. The `tests/` directory is local-only; do not stage or re-add it unless asked.
- Do not impose test-first development unless the user or feature plan requests TDD. Otherwise, order verification and implementation by their actual dependencies.
- Every task must be specific enough to execute from the design documents without copying those documents into the task description.

## Checklist Format

Use this format for every task:

```text
- [ ] T001 [P] [US1] Action with exact file path
```

- Use sequential task IDs.
- Add `[P]` only when tasks can run in parallel without touching the same files or depending on incomplete work.
- Add `[USn]` to user-story tasks only. Setup, shared prerequisites, and polish tasks have no story label.
- State a clear action and exact file path.

Examples:

- `- [ ] T001 Add feature configuration in src/NocIfc.Application/Features/<Feature>/<Configuration>.cs`
- `- [ ] T005 [P] Add a request handler in src/NocIfc.Application/Features/<Feature>/<Handler>.cs`
- `- [ ] T012 [P] [US1] Add application tests in qa/NocIfc.Application.Tests/<Feature>/<Tests>.cs`
- `- [ ] T014 [US1] Add a web page in web/src/pages/<feature>/<Component>.tsx`

## Completion Report

Report the path to `tasks.md`, total task count, task count by story, parallel opportunities, independent verification criteria, MVP scope, and format validation. Suggest `/speckit.analyze` as a manual consistency check; suggest `/speckit.implement` only after findings are addressed and implementation is authorized. Do not invoke either automatically.

## Done When

- `tasks.md` follows the template and contains ordered, story-grouped tasks with valid IDs and paths.
- Required verification tasks and data-model citations are included.
- Completion is reported to the user.
