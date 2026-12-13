# Stable decision semantics

Contract revision 1 defines the ordinary decision matrices in Spdx.Compliance 0.6.0. The unit of evaluation is one license declaration in one component context. The matrices define the decision at each parsed node. Global presence rules and component evidence can add an enclosing finding. The finding tree exposes decisions, selections and evidence. `ComplianceEvaluation.GetActionSummary()` returns current actions and contingent branch conditions under the rules below.

Starting with 0.2.0, `EvaluateParsed` applies these rules to an admitted original syntax
tree. `OrSelectionSet.ApplySelections` uses the same validation for exact selection
batches and returns the residual expression without deciding which licenses are allowed.

## Term rewrites and presence

Schema 2 term aliases use exact known spellings after catalogue canonicalization,
including an adjacent plus. A matching alias on the left of WITH can replace that
left term and carry forward the original exception. A pair-valued target and an
existing exception produce `Review / AliasExceptionConflict`. The finding retains
both terms and the original exception span. An independently denied original exact
term takes precedence.

An explicit denial of the original exact term continues to apply. Otherwise policy
evaluation uses the effective exact term, running its notice check when applicable.
A WITH pair, including one introduced by an alias, requires a decision for the
complete pair. Schema 1 and schema 2 use the same exact-pair decision semantics
for unmapped terms. An original exact allow alone cannot authorize an effective term.
Conflicting original and effective allow and deny rules fail policy loading.

Presence rules scan every original occurrence, including discarded OR alternatives.
They check the original and mapped license bases, exact plus terms and any exact
WITH pairs configured in schema 2. A rejected pair rewrite is also checked against
its configured target. Any hit yields `Deny / ProhibitedPresence` in original source
coordinates. The exact matched key is exposed for global bans and findings on
aliased terms or exact WITH pairs. Combined conclusion and CycloneDX evidence retain
the keys per scanned source.

Schema 2 checks the union of the profile's local presence rules and
`globalProhibitions`. A global rule may coexist with a route-level allow.
Presence denial takes precedence even if that route was discarded by the
recorded choice. When the requested profile is unknown, global rules can still
deny a source admitted within the input limits. A named profile's decisions,
rankings and delivery obligations are evaluated together using its effective lists.

## Delivery requirements

Every file requirement for the active exact term must verify. The operand
retains all its `NoticeRequirements` in configuration order. The strongest
result supplies the operand's ordinary decision and reason.

| Inventory evidence for applicable files | Decision | Operand reason |
| --- | --- | --- |
| Any supplied digest differs | Deny | `NoticeMismatch` |
| Otherwise, any required path is absent from a complete inventory | Deny | `NoticeMissing` |
| Otherwise, any required path lacks evidence in a partial or absent inventory | Conditional | `NoticeUnverified` |
| Every required file has a matching digest | Allow | `NoticeVerified` |

A failed requirement remains a finding. Pending checks on the active route
still appear alongside a mismatched file on that route. For open ORs, the
normal action rules apply only to eligible alternatives.

Shared plural notice actions are ordered by the first occurrence in the
applicable collection, breaking ties by rule order. A file required by at least
one current occurrence appears in current actions. Otherwise it appears once
in the contingent collection. A contingent shared check's displayed
`RequiredChoices` is its first path. `NoticeSources` lists all paths and
original occurrences in traversal order. Any listed path is sufficient to
activate that file check. A selected OR excludes discarded sources from the
action summary and retains their individual findings.

## AND

All operands are mandatory. Rows are left operands and columns are right operands.

| AND | Allow | Conditional | Review | Deny |
| --- | --- | --- | --- | --- |
| Allow | Allow | Conditional | Review | Deny |
| Conditional | Conditional | Conditional | Review | Deny |
| Review | Review | Review | Review | Deny |
| Deny | Deny | Deny | Deny | Deny |

For two or more operands, any denial yields `AndDenied`, otherwise any review yields `AndUnresolved`, otherwise any pending condition yields `AndConditional`. When all operands pass, the reason is `AndAllAllowed`. Each mandatory operand retains its own evidence.

## OR without a recorded choice

| Open OR | Allow | Conditional | Review | Deny |
| --- | --- | --- | --- | --- |
| Allow | Conditional | Conditional | Conditional | Conditional |
| Conditional | Conditional | Conditional | Conditional | Conditional |
| Review | Conditional | Conditional | Review | Review |
| Deny | Conditional | Conditional | Review | Deny |

For two or more alternatives, any allowed or conditional route yields `Conditional / ChoiceRequired`, even if only one route is eligible. All denied yields `Deny / OrAllDenied`. All other reachable combinations yield `Review / OrUnresolved`.

## OR with a valid recorded choice

| Selected operand | OR decision | OR reason |
| --- | --- | --- |
| Allow | Allow | ChoiceAllowed |
| Conditional | Conditional | Selected operand's reason |
| Review | Review | Selected operand's reason |
| Deny | Deny | ChoiceDenied |

This table applies for every combination of unselected siblings, at every nesting level. Findings retain all operands in source order. A selection identifies a direct operand by its index in the full child list. Two identical license strings can identify distinct occurrences.

## Input and selection boundaries

* **Unknown (S1).** Missing license data, whole-field `NOASSERTION` and an exhausted expression budget can produce `Unknown` for the input. A syntactically valid, unrecognized license ID produces `Review / UnknownId`. The matrices cover operands of successfully parsed SPDX expressions. If a future input model admits an unknown operand, preserve missing information: `Allow AND Unknown` and `Deny OR Unknown` yield `Unknown` in the absence of an independent review reason. A proven denial on a mandatory route still yields `Deny`.
* **Invalid (S2).** A malformed declaration, such as `MIT OR (`, fails as a whole. A stale, conflicting or invalid selection set is rejected atomically with `Invalid / SelectionMismatch`. No decisions are inferred from a usable prefix or a partly accepted set. `Invalid` as a hypothetical child has no public aggregation table. On a parsed declaration, an explicit presence ban can give the top-level `Deny / ProhibitedPresence` even for an unselected occurrence or a rejected selection. The underlying finding remains available.

Since 0.5.0, selection admission distinguishes a disproved binding from a check
that a limit interrupted. This applies to text and parsed evaluations,
conclusion replay, evidence sets and CycloneDX occurrences.

| What the evaluator establishes | Selection outcome |
| --- | --- |
| A known wrong source key, stale exact text or mixed choice modes | Reject with `SelectionMismatch`, even if a separate limit keeps the assessment incomplete. |
| Admitted syntax proves a mismatch in the OR spans, indices or active route | Reject the whole batch with `SelectionMismatch`. |
| The available source could match, but a limit prevents testing its binding | Leave the selection unavailable and the assessment incomplete. Report `Unknown / LimitExceeded` if no stronger fact applies. |
| The entire batch binds | Use the admitted batch for the applicable decision or replay, subject to the remaining policy and evidence checks. |

When native admission stops before a tree is available, a matching batch,
an explicit empty batch, and legacy branch text can all remain unavailable.
Tree-dependent claims about their validity wait for admission. Retain the
native limit diagnostic even when a mismatch already established determines
the finding. Neither rejected nor unavailable requests activate any entries
in the affected evaluation. Incomplete assessments suppress effective advice.

## Current actions and branch conditions (S3)

A **current action** is a step required on the active route. A **branch condition** is a step that would apply if its alternative were chosen. Selecting a branch changes which actions apply. It does not erase evidence.

* On an active AND, inspect every operand. Parentheses preserve the route.
* At an active open OR with reason `ChoiceRequired`, the current action is to choose one direct alternative. Each alternative's pending conditions are contingent on that particular choice. For nested open ORs, the ancestor choices identify when an inner choice or condition becomes current.
* At a selected OR, follow the selected child. Conditions on discarded alternatives remain available as inactive evidence. They do not enter either the current queue or the remaining possible routes. An active open OR with reason `OrUnresolved` or `OrAllDenied` supplies no eligible choice to request.
* A mandatory AND operand can contribute an independent step alongside an ordinary denial or review elsewhere in the AND. Global presence bans, invalid selections, incomplete evaluations and unresolved source conflicts suppress action guidance while retaining their evidence. A correction mismatch wrapper keeps its underlying finding as evidence.
* `ComplianceEvaluation.GetActionSummary()` projects known choices, NOTICE checks and legacy correction confirmations. Keep reasons, evidence, source locations and completion state with the evaluation when using the summary.

Assume MIT is allowed and an OFL-1.1 rule requires a particular NOTICE in the delivery:

| Evaluation of `OFL-1.1 OR MIT` | Decision / reason | Current action | Branch condition |
| --- | --- | --- | --- |
| No choice, NOTICE unverified | Conditional / ChoiceRequired | Record one choice | Choosing OFL requires checking NOTICE |
| OFL selected, NOTICE unverified | Conditional / NoticeUnverified | Verify NOTICE for this delivery | None |
| OFL selected, NOTICE verified | Allow / ChoiceAllowed | None | None |
| MIT selected, NOTICE unverified | Allow / ChoiceAllowed | None | None. OFL evidence remains in the tree. |

See [policy, selection and evidence APIs](compliance.md).

## Route availability and recommendations

The alternative analysis projects an already evaluated declaration. It
considers a route fully available when all its retained terms are allowed
under current evidence. A selected OR inherits its selected child's
availability. An open OR uses the best available child, an AND requires every
child, and a group inherits its inner expression. From best to least
available, the states are `Available`, `RequiresEvidence` and `Unavailable`.
This calculation preserves independent mandatory terms. It visits the tree
without enumerating combinations of independent choices.

A global presence denial blocks overall availability even when a particular
branch is locally available. Unconfigured profiles, invalid declarations and
bindings, and incomplete evaluations also yield no verified route. Local
participation follows ancestor choices independently of availability. An
unselected child of a selected OR is discarded. Every child of an open OR
is contingent unless its parent is already discarded.

A verified route completes choices in source order and includes any
existing valid bindings. Single-ID advice ranks only complete Allow paths
through groups and open ORs to one known, nondeprecated ID. A witness can
contain a compound, pair, plus term or reference. Every returned batch is
replayed once against the original parse, policy, profile and evidence, with
no remaining open choices. Recommendations apply only to new choices.
Historical comparison and document evaluation keep their own blockers. A
recommendation from separately analyzing one original string applies only to
that string under the supplied context. Use the effective compound assessment
when acting on its occurrence.

| First applicable condition for a recommendation query | Status |
| --- | --- |
| Evaluation exceeded a resource limit | `Incomplete` |
| Whole-expression route availability is `Unavailable` | `Blocked` |
| The caller supplied a selection, including an empty batch | `SelectionSupplied` |
| The declaration has no open OR | `NoOpenChoice` |
| The effective ranking is empty | `Disabled` |
| No allowed single-ID route exists | `NoEligibleLicense` |
| Allowed single-ID routes exist outside the ranking | `NoMatchingRank` |
| The chosen batch fails verification | `ReplayRejected` |
| The best-ranked route replays to a complete Allow | `Recommended` |

## Category route semantics

Category evidence describes the supplied expression independently of the distribution
decision. `GetCategoryAnalysis` computes whole-expression summaries in one route scope.

| Scope | Considered routes |
| --- | --- |
| `Structural` | All original routes consistent with accepted choices, including denied, unresolved and conditionally eligible routes. This is the default. |
| `Allowed` | Routes that can reach `Allow` by recording any remaining choices with the supplied evidence. Global presence rules can remove the entire route universe. |

Possible categories form a union across contributing branches. Every AND child
contributes its required categories. An open OR requires only the categories shared
by all its contributing children. A selected OR takes its chosen child, and a
group takes its inner result. The tree preserves each occurrence even if different
branches share a category. With no whole-expression route, `HasConsideredRoutes` is
false and both summary sets are empty. Subtree sets and local availability remain
inspectable. A category in every route can have different originating occurrences.
`IsRequired` on an occurrence indicates that the specific source occurrence is in
every considered route. For example, in `(MIT OR GPL-3.0-only) AND LGPL-2.1-only`,
the LGPL occurrence remains structurally required even if MIT is the only allowed
OR branch.

The tree exposes unclassified occurrences, their participation and whether any
considered route can include one. At an open OR, `IsMixedChoice` detects different
nonempty possible category sets among its contributing direct branches after the
caller-supplied ordinal exclusions. Each nested OR has its own flag and branch tree.
Category matches and sets retain excluded comparison IDs. An allowed WITH pair can
carry explanatory tags without adding a policy action.

A rejected binding keeps admitted occurrences available for inspection and leaves
the whole-expression route scope empty. Without a configured profile, the projection
can still bind valid structural choices and summarize structural routes. The allowed
scope is empty. The projection uses the same expression ceilings and computes the
sets over the tree without enumerating combinations of independent choices.

## Residual review semantics

`GetReviewConcerns` (introduced in 0.3.0) is a separate, optional projection for one
admitted declaration. The [review API](compliance.md#report-residual-review-concerns)
describes the options, result and source coordinates. Existing category results keep
their route scope and comparison rules.

| Applicable fact | Effect on review |
| --- | --- |
| The evaluation reached a native limit | Return `Incomplete` and retain known native issues, including a profile or binding issue if applicable. |
| The declaration is missing, empty, a sentinel or invalid, the profile is unavailable, or a binding was rejected | Return `Unavailable` with the applicable issues and available native findings. Preserve blockers even if a stronger denial governs the decision. |
| A review budget is exceeded | Return `Incomplete` with the query limit and observed lower bound. |
| The projection completes | Return all admitted atomic occurrences and OR evidence, with zero or more groups. Unresolved operands, pending evidence, alias conflicts and denials can occur in a complete result. |

After admission, accepted choices discard unselected branches. Every locally
`Available` subtree drops out of the residual group fold, including an OR under an
unavailable AND or a locally available expression under a global ban.
`RequiresEvidence` still contributes. Discarded and covered occurrences retain
their evidence and the reason for omission. A global presence ban still governs
the original decision, even if review groups are empty. Preference rankings apply
to the recommendation query.

Parentheses pass the remaining categories through. AND collects each child's
categories and carries any mixed descendant to its enclosing OR. A mixed child
of AND leaves its mandatory siblings independent until a contributing open OR
encloses them. At each such OR, compare the nonempty residual category sets of
its direct branches after comparison exclusions. A proper subset differs. If two
sets differ or a contributing descendant is mixed, attribute all surviving
tagged occurrences under the OR to the outermost governing mixed choice. Retain
the direct and inherited causes on individual choices. Comparison ignores empty sets
and uses only configured category tags.

The default group precedence is mixed, then exception, then category. A WITH
occurrence counts once, with its native explanatory child evidence attached.
A pair can inherit tags from its left operand even when no exact pair rule exists.
Exception groups require a pair that survived local pruning and carries tags.
An alias that introduces a pair can contribute to exception review.
If the alias target and source both supply an exception, even the same one,
the rewrite conflicts and the effective identity is absent. This still holds
when an exact denial masks the conflict in the native finding. Review can include
the rejected target's exact and left-operand category rules, with separate roles.
Use the canonical source pair for display and retain the target as evidence.
The original evaluation still supplies the decision, obligations and replay evidence.

## Comparing and evaluating a conclusion

Each input must be a successful parse. Field-less and malformed inputs can be
handled through the ordinary field API. The combined operation checks each
input against the policy's parser ceilings before traversing it.

`CompareConclusion` compares ordered syntax trees. It ignores spacing and
redundant grouping, flattens adjacent ANDs or adjacent ORs for comparison, and
compares known identifiers using their catalogue roles. Operand order,
multiplicity, plus and exact WITH pairings remain significant. Unknown
identifier spellings compare ordinally. References require identical components
and an asserted common document scope. Reference resolution and approval are
independent policy findings.

A supplied batch binds to the original declaration, including its source key
and exact text, before its residual is compared. The original agreement remains
available even when a selection changes the result. Without a supplied batch,
equal full expressions keep their choices open. For a changed atomic conclusion,
the comparison follows groups and ORs and distinguishes zero, one and multiple
paths. An AND cannot be reduced to an atom by OR choices. For a changed compound
with potentially relevant choices, the operation requires an explicit replay.
Ambiguity and the need for a binding are completed assessments.

An explicit request, including an empty, rejected or unavailable batch,
blocks inference. Binding and acceptance are separate checks. An admitted
declaration can establish a binding mismatch when the conclusion exceeds a
ceiling. A successful binding in that case still leaves the comparison
incomplete and cannot establish agreement.

Audit is the default. It leaves an inferred disagreement unresolved and
computes its hypothetical replay separately. `AcceptUniqueSelection` permits
a unique inferred path to serve as the caller's choice. A successfully bound
supplied selection whose residual agrees is accepted in either mode. The trust
mode addresses agreement. Both modes apply the same distribution policy and
presence rules.

| First applicable fact | Effective outcome |
| --- | --- |
| Any configured presence rule matches in either admitted source | `Deny / ProhibitedPresence`. Prefer the first declaration hit, then the first conclusion hit. |
| A mandatory route, verified selection or independent conclusion is denied | `Deny` with that policy finding. An unverified replay leaves the ordinary open-OR decision applicable. |
| A supplied selection fails to bind | `Invalid / SelectionMismatch`, including mixed selection inputs. |
| Either input exceeds a ceiling | Incomplete `Unknown / LimitExceeded`. Unavailable binding remains unresolved. Independently disproved binding and applicable denials retain precedence and incomplete status. |
| The comparison remains unresolved | `Review / SourceConflict`, with the structural relationship available separately. |
| The ordinary evaluations yield different remaining decisions | Prefer `Review`, then `Unknown`, then `Conditional`, then `Allow`. Prefer the active declaration's finding on a tie. |

Each source retains its ordinary policy tree. The result exposes all known
presence hits and contributing causes alongside the decisive finding. An unknown
profile yields `ProfileUnconfigured` in its admitted source evaluations.
Applicable global presence rules still contribute their own findings.
Policy completeness tracks admitted work
independently of agreement.

Effective actions come from the original declaration's active route. A verified
choice removes that OR's action. Remaining open choices and notice requirements
retain their original spans. An unresolved comparison, rejected selection,
presence ban or incomplete evaluation suppresses effective advice even when an
ordinary denial takes precedence. Independent mandatory actions can remain
alongside an ordinary denial. The replay's own actions remain available through
`ReplayEvaluation`.

## CycloneDX evidence precedence

Schema 1 and schema 2 with verification omitted or disabled use the legacy
primary evaluation and observation comparison in `Analyze`. Both report APIs
apply the [cumulative evidence budgets](compliance.md#cyclonedx-limits-and-coverage).
Combined evidence evaluation is enabled by the schema 2 preset or by detailed analysis with
independently selected interpretation, whole-evidence presence or explicit replay.
The adapter uses the same structural comparison and replay rules for eligible
field pairs and records every contributing field by JSON Pointer.

| First applicable fact | Effective CycloneDX outcome |
| --- | --- |
| A configured presence rule matches in the primary, eligible pair or additional scanned fields | `Deny / ProhibitedPresence`. Check the paired declaration before the conclusion and retain all hits at their original spans. Whole-evidence checking extends the scan to the other primary and observed fields in projection order. |
| The primary license or an applicable route of the eligible declaration is denied | Preserve the denial at its original field pointer, including when comparison or binding remains unresolved. Readable fields in a structurally eligible pair can contribute mandatory denials even when the other field exceeds a budget. A denial in an unrelated observation is independent evidence. |
| The primary field is invalid or a supplied selection fails to bind | Preserve the invalid finding with its original reason. |
| Required evidence work exceeds a budget | Incomplete `Unknown / LimitExceeded` in combined evaluation or on a cumulative evidence stop. An independent denial or invalidity still wins with incomplete coverage. Replay can remain unavailable if the scan cannot establish the target's role. |
| Disagreement, malformed evidence or a failed correction check remains | Review with the contributing causes. Structural ambiguity and a missing compound binding are available on the comparison when an eligible pair was fully evaluated. |
| The relationship is verified or comparison is unnecessary | Use the applicable ordinary result. For a verified pair evaluate the active declaration and the primary conclusion, retaining the stricter result. |

Presence uses a complete SPDX parse even when an ID slot or a sibling member is
malformed. Names contribute through explicit name rules. Unreadable expressions,
paths and URLs provide no SPDX parse for a presence hit. The evidence model retains
both source-field validity and scan coverage. A matching correction verifies
the correction claim independently of the distribution result.

The decisive cause locates the relevant field, collection or component.
`ComplianceEvaluation.SourceKey` locates the string for finding-tree spans.
Each distinct fact at a JSON Pointer appears once in `Causes`, even when the
adapter and comparison recompute it. Separate pointers, spans, selected routes
and other differences in finding evidence remain visible.
Effective actions use the active route and its own source coordinates. Rejected replay,
incomplete work, unresolved evidence, a failed correction check and a presence ban
suppress them even when a stronger decision wins. A normal denial can coexist
with an independent mandatory action. A hypothetical comparison replay remains
available for inspection through the detailed evidence.
The ordinary schema 1 report retains its original action projection alongside
a stronger denial. Detailed reports and CycloneDX aggregates use the occurrence's
correction result when projecting advice for either schema.
Unfinished evidence work prevents an effective allowance or action based on that
work. Detailed evidence may still expose a comparison completed before a later
stop. Fully evaluated occurrences keep their local outcomes if a later document
limit leaves the overall report incomplete.

## Trusted corrections and aggregate coverage

The schema 2 subject check reports the result of pinning the catalog bytes,
matching the asserted source label, and finding an applicable rule separately.
An unsupported kind, missing identity, invalid version, no match or multiple
matches cannot establish applicability. The correction status additionally
checks the claimed rule and concluded license. The result carries no
distribution decision. In CycloneDX the correction status is available beside
the decision, including when a denial or invalid input takes precedence.

Aggregation groups the final decision, reason, completeness and role under
the original exact policy and profile. Its action counts reflect the evaluated
actions, including any suppression. A selected subset can contain only allowed
outcomes while its source report has unknown totals or incomplete evaluation.
Use both the coverage and the selected decisions when interpreting that subset.

## Attributed license evidence precedence

The following matrix applies to `ComplianceEngine.EvaluateEvidence`. It uses
caller-designated primary and conclusion positions and independently processes
applicable additional observations.
The [evidence guide](compliance-evidence.md) describes the contracts and
source coordinates. Use the CycloneDX rules above for its report adapter.

| First applicable fact | Effective outcome |
| --- | --- |
| A configured presence rule matches in an evaluated fixed or applicable additional source | `Deny / ProhibitedPresence`. Prefer the earliest matching evidence position and its first recorded hit. Presence includes discarded OR alternatives and takes precedence over ordinary policy and source barriers. |
| A fixed input has a decisive ordinary denial | Preserve the denial, including from an accepted primary selection or an independently denied conclusion. Prefer the active primary when both fixed inputs deny. An ordinary denial in additional evidence remains an independent finding. |
| A fixed input has a decisive invalid result, or the requested selection is known to have failed binding | Preserve the invalid finding or report `Invalid / SelectionMismatch`. Prefer the earliest fixed position, and prefer that field's own invalidity over a binding mismatch at the same position. A limit that prevents establishing a binding leaves it unavailable. |
| A native or cumulative limit stopped required work, or source delivery or caller analysis is incomplete | `Unknown` with `LimitExceeded`, `EvidenceSourceIncomplete` or `EvidenceAnalysisIncomplete`, as attributed in the causes. An earlier row can win while coverage remains incomplete. |
| A structural disagreement remains unresolved | `Review / SourceConflict`. This includes an unaccepted inferred selection or a differing comparable additional source. |
| An additional source has unknown applicability | `Review / EvidenceApplicabilityUnknown`. |
| Required interpretation remains unresolved | `Review / EvidenceUninterpreted`. This includes applicable uninterpreted material and structural comparison blocked by unverified reference scope. An applicable additional field that finished with unusable syntax retains its native finding and can contribute this review cause. |
| No evidence barrier takes precedence | Keep the ordinary applicable primary or pair assessment. An accepted pair applies both the active declaration and the conclusion under the supplied policy. |

The decisive cause is included in `Causes`. Within the same presence or
review barrier class, prefer the earliest evidence position and the first
recorded cause at that position. For exhaustion and caller completeness
causes, prefer an indexed cause over request-level causes. Unknown policy
profiles still allow admitted sources to be checked for global presence
rules and input errors.

Additional comparable sources compare with the original primary before any
choice. Only an observed source can also agree with an accepted conclusion.
An equal match on either available comparison resolves that source's
structural concern. Otherwise unverified reference scope is an interpretation
concern. A difference yields a conflict. Complete syntax in an invalid ID
field can still supply presence facts, while its field error prevents
agreement. Unknown applicability prevents scanning that additional source.
Inapplicable sources contribute neither policy checks nor a barrier.

Incomplete coverage, a presence denial, rejected binding or unresolved
evidence suppresses effective advice even when an ordinary denial wins.
A normal policy denial can still coexist with independent mandatory actions
on the active route. The fixed assessment, independent source evaluations
and any hypothetical replay retain their available evidence. Completion
checks and action coordinates apply to the particular evaluation being used.
