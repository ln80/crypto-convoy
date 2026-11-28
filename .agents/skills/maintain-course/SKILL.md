---
name: maintain-course
description: "Update crypto-convoy's local protocol course in learning/course when the protocol, a decision, or the public API changes. Correct stale lessons before adding lifecycles, state diagrams, or comparisons. Use when the user asks to update, extend, or maintain the course."
---

# Workflow: maintain the protocol course

**Use when** the protocol, a decision, or the public API changed, or when extending `learning/course/`. The course is local and gitignored. The short notes in `learning/patterns/`, `learning/concepts/`, and `learning/lessons/` are design history. Do not rewrite them to match a deferred or superseded decision. The course says when a note describes one, and a note whose concept the protocol retired gets a status line (see [Retired concepts](#retired-concepts-preserve-and-mark)).

## Order

1. **Correctness before new lessons.** Read the decision status in `docs/decisions.md` and the operation in `docs/protocol.md`. A lesson or diagram that shows a removed record as current is a bug; the fix is to mark it retired, not to delete it (below).
2. **Lifecycles.** One lesson per lifecycle, not per method. A public operation in protocol §12 appears in exactly one lesson.
3. **Elsewhere.** Only when that decision has a Rejected line. Four to eight sentences after the code, in a folded `> [!example]- Elsewhere: how other systems do it` callout: the other construction, the property it aims at, and the Rejected line. No second course.
4. **Changes log.** Add an entry at the top of `learning/course/changes.md`: the date, the commit caught up to, each spec change with the lesson it touched, and any change to the course's shape. A reader rereads only those lessons.

## Retired concepts: preserve and mark

When the protocol stops using a record, key, check or technique that is still a sound idea, the course keeps it and says it is no longer used. A reader learns more from "we did this, here is why it went, here is what replaced it" than from a gap. Deleting a concept only because the protocol no longer has it is a bug.

- **Mark it.** Where the concept is taught, add a callout before its technique:

  ```markdown
  > [!warning] No longer used (D-NN)
  > Since D-NN the protocol doesn't use X. What replaced it: Y ([[course/…|lesson]], §N). Why: one sentence from the decision's Problem.
  ```

  With no replacement, say "Nothing replaces it:" and what covers the risk now, or the accepted residual.
- **Keep the teaching.** The problem, the technique and its diagram stay, in the past tense where they describe what the protocol did. The diagram's title says "(retired, D-NN)". The concept stays valid on its own terms; the callout says why this protocol dropped it.
- **Code.** Quoted code must exist. Quote the last version from git, with the commit on the line above (`src/team/anchors.ts@<commit>:12-40`), or show the current code that replaced it.
- **Whole lessons.** A lesson whose subject is retired stays, with the callout at the top, and the chapter index lists it under a "Retired" heading with the decision. Its check stays; its answer says what the protocol does now.
- **Current lessons.** A lesson about what replaced it links back to the retired one in one sentence ("this replaced [[…]]").
- **Notes.** A note in `patterns/`, `concepts/` or `lessons/` keeps its body; add one line under its title: "Not used by the protocol since D-NN: replaced by …".
- **Not shipped vs retired.** Designs recorded and never in the protocol (deferred, rejected before release) stay in `22-not-shipped`. Concepts the protocol used and then removed are retired where they were taught.

## Lesson shape

Obsidian markdown. Frontmatter `tags: [course, chapter/…]`. Problem and Predict are callouts (`> [!failure]`, `> [!question]`). Technique, diagram, and code are headings. Code is a `ts` fence with the path and line numbers on the line above, quoted from the file. Answers live only in that chapter's `answers.md`, under a heading the check links to with a path, `[[course/…/answers#Heading]]`.

**First pass, second pass.** The visible text teaches the idea; what a first reading can skip is folded:

- the spec trail, last before the check: `> [!abstract]- Spec trail: ids and sections`, with the `§`, `D-`, `SP-`, `TH-` ids. A `See [[note]]` line stays outside, after it;
- a scar: `> [!bug]- Scar`;
- Elsewhere (above).

Keep ids in the visible prose only where the sentence needs one to be checked; a chain of decision numbers ("D-50 as first written… D-51… D-54") belongs in the fold.

**Length.** One lesson, one problem. A lesson that grows a second Problem callout is two lessons: split it, renumber, and fix the links, the chapter index, the footers and the answer headings.

**Order.** A chapter index groups its lessons: core, operations, the flow (the main path), then edges and Retired. Chapter 3's files are numbered by group (01–07 core, 10–15 operations, 20+ edges and retired, 99 the flow), so a new lesson takes a free number in its group. Footers (`Previous: … Next: …`) follow the index order; the flow's footer points to the next chapter and names the edges.

**Exercises.** `learning/exercises/NN-chapter.exercise.ts` holds runnable scenarios on the repo's test fixtures, each prediction left as `"?"`; their answers are under `## Exercises` in the chapter's `answers.md`, and the lesson ends on a `> [!tip] Try it` callout before its check. When a scenario's API or error changes, fix the exercise; check it by filling the answers into a scratch copy and running `npx vitest run --config learning/exercises/vitest.config.ts`, then restore the blanks. Never leave `src/` changed after a prove-the-guard check.

**Cheat sheet and flashcards.** `learning/course/cheat-sheet.md` lists every key, record and error code with its lesson: update it when one is added, retired or moves. The decks in `learning/course/flashcards/` are generated: rerun `python3 -I learning/scripts/build-flashcards.py`, which fails when a check and its answers don't have the same count.

## Diagrams

Mermaid only. No colors, no `style`, no `classDef`. One screen. A box is a key, a record, or a check that exists now.

| Kind | Use for |
| --- | --- |
| `stateDiagram-v2` | A few named states and forbidden arrows: vault status, team access, owner-overview status |
| `sequenceDiagram` | A call that crosses the vault, the server, another member, or a second context |
| `flowchart` | A key relationship or a pure plan |

No diagram for a length check, a label, or a single MAC.

## Record shapes

`learning/course/record-shapes.md` is the field-by-field reading page: one TypeScript sketch per current record, so two records that share a name can be told apart. It is a tool beside the cheat sheet, not a lesson, and it draws no retired record.

A lesson that introduces a record may show the fields that lesson is about under `## Shape`, after the diagram (after the technique, when the lesson has no diagram) and before the code. The line above the fence names the protocol section and calls it a reading sketch. The fence does not cite a file: a `ts` fence with a path is a source quote and must exist at those lines. The sketch and the shapes page name the same fields; a spec change updates both, and the lesson links to the page for the rest of the record.

## Stale terms

These names are not in v1. A lesson may use them only in `22-not-shipped`, or under a "No longer used" callout, and either one states the decision status:

- a `grant` record, `grantOp`, holding a version by a grant
- `invite` record, `inviteMac`, a join secret, `autoApproveInvites` (an invite is a link value since D-68, never a record)
- a continuity signature, proof kind `continuity`
- the `team-state` record, `teamStateKey`, a compare-and-set write on `revision`, the reasons `state_conflict` and `state_unreadable`, a bundle without a floor (retired by D-66)

Current rules the course must match: D-37 (roster only; every access change is a rotation), D-68 (an invite carries an anchor, a seed and an owner-signed ticket; superseded D-32), D-38 with D-68 (proof is `recovery`, `invite` for a first join, or `none`), D-39 (a wrap replacement is `replace`; the previous live record is archived), D-66 (every bundle holds a floor; a team's roots are the floor, the local anchor and the vault's anchor).

## Done when

- Chapter indexes, footers and answer headings match the lessons; `build-flashcards.py` passes.
- The exercises pass with their answers filled in, and fail with the blanks.
- A Shape sketch and `record-shapes.md` name the fields the protocol gives that record, and the page lists every current record.
- `changes.md` has an entry for this update; the cheat sheet names every current error code and key.
- Every §12 operation is named in one lesson.
- A cited `D-` / `SP-` / `§` exists in `docs/`.
- Wikilinks to removed lesson filenames are gone.
- Every retired concept the course teaches carries a "No longer used" callout naming the decision and what replaced it; nothing was deleted only because the protocol stopped using it.
