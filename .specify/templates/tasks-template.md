---

description: "Task list template for feature implementation"
---

# Tasks: [FEATURE NAME]

**Input**: Design documents from `/specs/[###-feature-name]/`

**Prerequisites**: plan.md (required), spec.md (required for user stories), research.md, data-model.md, contracts/

**Verification**: Include tests and other verification tasks required by the project
constitution, project context, feature risk, or explicit user request. The tracked C# xUnit
projects are under `qa/`; the separate `tests/` directory is local-only and MUST NOT be staged
or re-added unless the user asks. Use real paths found in the current worktree. Remove a
story's Verification subsection when no separate verification task is needed.

**Organization**: Tasks are grouped by user story to enable independent implementation and testing of each story.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies)
- **[Story]**: Which user story this task belongs to (e.g., US1, US2, US3)
- Include exact file paths in descriptions

## Path Conventions

- **Backend**: `src/NocIfc.Domain/`, `src/NocIfc.Application/`,
  `src/NocIfc.Infrastructure/`, and the relevant host under `src/NocIfc.*`.
- **Frontend**: `web/src/`.
- **Tests**: use existing projects under `qa/`; do not invent test paths or stage files under
  the local-only `tests/` directory.
- **Shared contracts and docs**: `contracts/` and `Documentation/`.
- Use exact paths from the feature plan and current worktree.

<!--
  ============================================================================
  IMPORTANT: The tasks below are SAMPLE TASKS for illustration purposes only.

  The /speckit.tasks command MUST replace these with actual tasks based on:
  - User stories from spec.md (with their priorities P1, P2, P3...)
  - Feature requirements from plan.md
  - Entities from data-model.md
  - Endpoints from contracts/

  Tasks MUST be organized by user story so each story can be:
  - Implemented independently
  - Tested independently
  - Delivered as an MVP increment

  DO NOT keep these sample tasks in the generated tasks.md file.
  ============================================================================
-->

## Phase 1: Setup (Feature Integration)

**Purpose**: Feature-specific setup within the existing solution. Do not initialize the project
or recreate infrastructure that already exists.

- [ ] T001 Add or update feature-specific configuration at the exact path, if required
- [ ] T002 Add a feature-specific dependency only when the plan justifies it
- [ ] T003 [P] Add required feature documentation or resource files at their exact paths

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Missing or changed shared prerequisites that MUST be complete before any user
story can be implemented. Reuse existing infrastructure instead of recreating it.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete

Include only prerequisites this feature actually needs:

- [ ] T004 Add a required EF Core migration under `src/NocIfc.Infrastructure/Persistence/EntityFramework/Migrations/`
- [ ] T005 [P] Extend an existing application contract in `src/NocIfc.Application/`
- [ ] T006 [P] Extend existing authorization at the relevant API boundary
- [ ] T007 Add shared domain/application data required by multiple stories
- [ ] T008 Update feature-specific validation or error mapping where required
- [ ] T009 Add a feature-specific setting only when the design requires one

**Checkpoint**: Foundation ready - user story implementation can now begin in parallel

---

## Phase 3: User Story 1 - [Title] (Priority: P1) 🎯 MVP

**Goal**: [Brief description of what this story delivers]

**Independent Test**: [How to verify this story works on its own]

### Verification for User Story 1 (include tests when required by project policy or feature risk)

> Choose verification order from the plan and task dependencies. Do not impose test-first
> development unless the user or feature plan requests it.

- [ ] T010 [P] [US1] Add or update a focused test in the appropriate existing `qa/` project
- [ ] T011 [P] [US1] Add or update the relevant API contract test in `qa/NocIfc.Api.Tests/`

### Implementation for User Story 1

- [ ] T012 [P] [US1] Add the required domain type in `src/NocIfc.Domain/<Feature>/`
- [ ] T013 [P] [US1] Add the feature use case in `src/NocIfc.Application/Features/<Feature>/`
- [ ] T014 [US1] Add persistence behavior in `src/NocIfc.Infrastructure/` (depends on T012, T013)
- [ ] T015 [US1] Add API or UI behavior at the exact controller/component path
- [ ] T016 [US1] Add validation and error handling at the exact file path
- [ ] T017 [US1] Add operational logging at the exact file path when needed

**Checkpoint**: At this point, User Story 1 should be fully functional and testable independently

---

## Phase 4: User Story 2 - [Title] (Priority: P2)

**Goal**: [Brief description of what this story delivers]

**Independent Test**: [How to verify this story works on its own]

### Verification for User Story 2 (include tests when required by project policy or feature risk)

- [ ] T018 [P] [US2] Add or update a focused test in the appropriate existing `qa/` project
- [ ] T019 [P] [US2] Add or update the relevant API contract test in `qa/NocIfc.Api.Tests/`

### Implementation for User Story 2

- [ ] T020 [P] [US2] Add the required domain type in `src/NocIfc.Domain/<Feature>/`
- [ ] T021 [US2] Add the feature use case in `src/NocIfc.Application/Features/<Feature>/`
- [ ] T022 [US2] Add the required API or UI behavior in its existing project
- [ ] T023 [US2] Integrate with User Story 1 components (if needed)

**Checkpoint**: At this point, User Stories 1 AND 2 should both work independently

---

## Phase 5: User Story 3 - [Title] (Priority: P3)

**Goal**: [Brief description of what this story delivers]

**Independent Test**: [How to verify this story works on its own]

### Verification for User Story 3 (include tests when required by project policy or feature risk)

- [ ] T024 [P] [US3] Add or update a focused test in the appropriate existing `qa/` project
- [ ] T025 [P] [US3] Add or update the relevant API contract test in `qa/NocIfc.Api.Tests/`

### Implementation for User Story 3

- [ ] T026 [P] [US3] Add the required domain type in `src/NocIfc.Domain/<Feature>/`
- [ ] T027 [US3] Add the feature use case in `src/NocIfc.Application/Features/<Feature>/`
- [ ] T028 [US3] Add the required API or UI behavior in its existing project

**Checkpoint**: All user stories should now be independently functional

---

[Add more user story phases as needed, following the same pattern]

---

## Phase N: Polish & Cross-Cutting Concerns

**Purpose**: Improvements that affect multiple user stories

- [ ] TXXX [P] Update affected source-aligned documentation under `Documentation/`
- [ ] TXXX Refactor only when required to deliver the requested behavior
- [ ] TXXX Verify measurable performance targets when they are defined by the spec
- [ ] TXXX [P] Run required cross-cutting verification in the appropriate existing `qa/` project
- [ ] TXXX Verify authorization requirements from the spec and constitution
- [ ] TXXX Validate `quickstart.md` scenarios when that file exists

---

## Dependencies & Execution Order

### Phase Dependencies

- **Setup (Phase 1)**: No dependencies - can start immediately
- **Foundational (Phase 2)**: Depends on Setup completion - BLOCKS all user stories
- **User Stories (Phase 3+)**: All depend on Foundational phase completion
  - User stories can then proceed in parallel (if staffed)
  - Or sequentially in priority order (P1 → P2 → P3)
- **Polish (Final Phase)**: Depends on all desired user stories being complete

### User Story Dependencies

- **User Story 1 (P1)**: Can start after Foundational (Phase 2) - No dependencies on other stories
- **User Story 2 (P2)**: Can start after Foundational (Phase 2) - May integrate with US1 but should be independently testable
- **User Story 3 (P3)**: Can start after Foundational (Phase 2) - May integrate with US1/US2 but should be independently testable

### Within Each User Story

- Include verification required by the project constitution, project context, or feature risk;
  test-first ordering is required only when the user or plan explicitly requests TDD
- Domain types and contracts before application use cases
- Application use cases before host adapters
- Persistence and schema changes before dependent integration work
- Core implementation before integration
- Story complete before moving to next priority

### Parallel Opportunities

- All Setup tasks marked [P] can run in parallel
- All Foundational tasks marked [P] can run in parallel (within Phase 2)
- Once Foundational phase completes, all user stories can start in parallel (if team capacity allows)
- All tests for a user story marked [P] can run in parallel
- Models within a story marked [P] can run in parallel
- Different user stories can be worked on in parallel by different team members

---

## Parallel Example: User Story 1

```bash
# Launch required verification for User Story 1 together:
Task: "Add or update the focused application test in the existing qa project"
Task: "Add or update the API contract test in qa/NocIfc.Api.Tests/"

# Launch independent domain work for User Story 1 together:
Task: "Add [Entity1] in src/NocIfc.Domain/<Feature>/"
Task: "Add [Entity2] in src/NocIfc.Domain/<Feature>/"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete Phase 1: Setup
2. Complete Phase 2: Foundational (CRITICAL - blocks all stories)
3. Complete Phase 3: User Story 1
4. **STOP and VALIDATE**: Test User Story 1 independently
5. Deploy/demo if ready

### Incremental Delivery

1. Complete Setup + Foundational → Foundation ready
2. Add User Story 1 → Test independently → Deploy/Demo (MVP!)
3. Add User Story 2 → Test independently → Deploy/Demo
4. Add User Story 3 → Test independently → Deploy/Demo
5. Each story adds value without breaking previous stories

### Parallel Team Strategy

With multiple developers:

1. Team completes Setup + Foundational together
2. Once Foundational is done:
   - Developer A: User Story 1
   - Developer B: User Story 2
   - Developer C: User Story 3
3. Stories complete and integrate independently

---

## Notes

- [P] tasks = different files, no dependencies
- [Story] label maps task to specific user story for traceability
- Each user story should be independently completable and testable
- Run required verification and report any check that could not be run
- Commit after each task or logical group
- Stop at any checkpoint to validate story independently
- Avoid: vague tasks, same file conflicts, cross-story dependencies that break independence
