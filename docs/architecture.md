# Architecture

Spdx.Expressions is an independent net10.0 library with no runtime NuGet dependencies.
Its grammar, catalogue and package identities are separate. Applications and adapters
consume the library through its public API; their models and release processes are independent.

```text
Nullable field ──→ Read ──→ Missing / Empty / None / NoAssertion
                      └──→ original string passed to Parse for expression or failure

Source string ──→ Parse ──→ immutable AST + source/spans + budget measurements
                      │              │
                      │              ├──→ EnumerateNodes / Walk ──→ original nodes
                      │              │
                      │              ├──→ CheckLimits ←── new parser budgets
                      │              │               └──→ limit diagnostic or null
                      │              │
                      │              ├──→ Format ──→ deterministic spacing
                      │              ├──→ FormatCanonicalCasing ←── explicit immutable registry
                      │              │
                      │              ├──→ Resolve ←── source document + indexed reference context
                      │              │          └──→ definition or lookup status per reference occurrence
                      │              │
                      │              └──→ Validate ←── explicit immutable registry
                      │                         │
                      │                         └──→ all occurrences + independent flags
                      └──→ syntax/limit diagnostic, no partial AST

Embedded resources ──→ pinned length and SHA-256 ──→ JSON entries ──┐
                                                                    ├──→ sorted entries and lookup indexes
Selected bytes/streams ──→ bounded acquisition and schema checks ───┘
```

| Location | Responsibility |
| --- | --- |
| Spdx.Expressions/Parsing | Parser, options, diagnostics, AST, parse results and walker |
| Spdx.Expressions/Registry | Immutable catalogue model, load contracts and lazy embedded snapshot |
| Spdx.Expressions/Registry/Internal | Bounded acquisition, JSON/schema validation, display metadata and exact-byte identity for catalogue pairs |
| Spdx.Expressions/Validation | Complete occurrence collection and bounded diagnostics |
| Spdx.Expressions/Resolution | Document-scoped definition and alias indexes, lookup outcomes and provenance |
| Spdx.Expressions/Formatting | Shared renderer for spacing and opt-in catalogue casing |
| Spdx.Expressions/Internal | Explicit-stack syntax traversal shared by operations |
| Spdx.Expressions/Data | Exact upstream source bytes, provenance and notices |
| Spdx.Expressions.Tests | Independent NUnit fixtures |
| Spdx.Expressions.Examples | Runnable public-API scenarios with documented output |
| Spdx.Compliance | Distribution policy, structural conclusion comparison, decision trees, route availability, category and residual review queries, correction verification, actions and occurrence aggregation |
| Spdx.Compliance/Evidence | Public evidence input, options, attributed assessments, typed causes, limits and result contracts |
| Spdx.Compliance/CycloneDx | Document traversal, shared document evidence budgets, per-occurrence evidence projection and report integrity |
| Spdx.Compliance.Tests | Policy, decision, evidence and per-occurrence regression tests |
| Spdx.Compliance.Examples | Runnable policy, CycloneDX, flat review, evidence set and persistence examples used by the isolated package consumer |
| eng | Verification driver, process watchdog and external package consumer |

Expression types use the `Spdx.Expressions` namespace. Policy and component APIs
belong to the separate Spdx.Compliance assembly.
Internal shared helpers use Spdx.Expressions.Internal. AST constructors are non-public.
Collections do not expose mutable storage. Options are immutable and operations have
no shared mutable request state. The embedded registry is a lazy, thread-safe immutable
snapshot. On first access, the embedded reader verifies each resource against its pinned
length and SHA-256 before reading its version and entries with `JsonDocument`.
Each external load owns its byte snapshots, validates the pair under the caller's budgets
and computes its identity. Both paths use the same immutable entry types and registry
constructor. Parse, ordinary Format and AST traversal work independently of the catalogue.
Validation and opt-in canonical casing each use their explicitly supplied registry.

Parser recursion is bounded by explicit group depth; operator chains are flat lists.
Successful parses retain exact budget measurements inline with the original source and
root. CheckLimits compares those measurements with the supplied options in constant time.
Enumeration projects entry frames from the explicit stack shared with validation and
formatting. The walker dispatches the same nodes to typed callbacks. Diagnostic storage
never limits occurrence collection or changes error/reference flags. Ordinary Format
can reuse the source string when a single license or reference spans the entire input.
For other inputs it uses the shared renderer to copy source slices and format
operator spacing. FormatCanonicalCasing uses the renderer for every input and looks
up eligible IDs in the expected namespace. Both formatters preserve the original AST.

The [API guide](api.md), [syntax reference](syntax.md) and [catalogue guide](catalogue.md)
specify spans, results, lexical policies, limits and dataset identity. Keep those contracts
and independently specified fixtures aligned.

Documentation examples are source regions in the examples project. Repository checks compare
them with the complete programs in README/Usage; package smoke checks build the same source
through PackageReference and compare each scenario with the documented expected output.
Each documented program is also compiled and executed independently of the example runner.
The package consumer checks both catalogue input forms and validates the same expression
with the selected and embedded registries.
The library does not depend on the examples or documentation tooling.

Packaging generates README from the authored root file through eng/PackageReadme.targets,
using the SDK MSBuild task compiler. Source-control information is initialized before packing
the README. Relative links use RepositoryCommit when supplied, otherwise SourceRevisionId,
and fall back to main only when no commit is available. The package check requires the links
to match the repository commit stored in the nuspec. Fenced code is preserved verbatim. No second README is maintained; no PowerShell or network
request is needed by the pack target. These links require the referenced source revision to
be published before distribution; local checks verify paths and transformation, not remote
availability. The generated file is kept under obj and is not an embedded resource.

## Compliance package

The [Spdx.Compliance library](compliance.md) is a separate package. It uses the public
Spdx.Expressions APIs and keeps policy, CycloneDX and correction models out of the
parser assembly.

```text
Policy JSON ──→ validated name groups ──→ GetNamedLicenseRules() in source order
                                    └──→ ordinal lookup for component evaluation
CycloneDX 1.6 JSON ──→ bounded traversal ──→ component fields, eligible pair, presence and corrections
Direct conclusion ───→ original declaration and designated conclusion
Evidence set ────────→ bounded field assessments, optional pair and observations

Shared operations
    Field evaluation ──→ policy findings and source coordinates
    Pair assessment ───→ structural comparison and source-bound OR replay

Decision and reporting
    CycloneDX ─────────→ component decision, correction evidence and scan coverage
                     └─→ linked detailed evidence ──→ report integrity check
    Direct conclusion ─→ pair decision and replay evidence
    Evidence set ──────→ fixed inputs plus additional causes and request coverage
    Effective evaluations ──→ source-identified occurrences ──→ aggregation
Single declaration ──→ ordinary finding tree ──→ alternative analysis
                                                         │
                                                         ├──→ verified route or ranked recommendation
                                                         ├──→ structural or allowed category projection ──┐
                                                         └──→ residual review projection ─────────────────┤
                                                                                                          ↑
                                                                shared atomic rewrite and category matching

Spdx.Compliance ──→ Spdx.Expressions (field reader, catalogue, reference context)
                 └→ NuGet.Versioning (package versions and selectors)
```

Policy loading builds the [ordered rule view](compliance.md#inspect-named-license-rules)
and the exact name index together. The public view preserves the configured
license spelling before canonicalization. Evaluation uses the validated term.

The same distribution rules evaluate single expressions, original conclusion sources
and component declarations. The conclusion and CycloneDX paths combine ordinary
findings with evidence from presence, binding, comparison, coverage and correction
checks. Their shared resolver selects the decisive fact, the source tree and the active
route with its advice eligibility. Selection binding checks available source coordinates
and exact text before validating the batch against admitted syntax. Budget interruptions
can leave binding or replay unavailable. CycloneDX determines pair roles from field shapes
and acknowledgements independently of syntax admission when enough entries remain
visible, and supplies collection and component findings in their original JSON
Pointer coordinates.
Generic evidence evaluation takes source roles, applicability and document scope
from the caller. It preserves independent source results and uses its designated
pair for comparison and source-bound OR replay. Additional applicable evidence
contributes presence and agreement facts. The evidence decision applies its own
[precedence rules](compliance-decisions.md#attributed-license-evidence-precedence)
to the fixed assessment and attributed causes. Cumulative admission, evaluation and
projection budgets bound the request. Coverage tracks the caller's acquisition
and analysis assertions and the library's enumeration, evaluation and comparison.
The registry identity is available on an ordinary policy evaluation.
The single-declaration analysis computes availability from ordinary findings and
verifies each proposed batch by replay against the original parse and context.
Schema 2 aliases supply effective terms to policy evaluation and presence checks.
Comparison and replay continue to operate on original syntax. The category
projection combines exact rule matches with the original occurrence tree and
local availability, retaining branches outside the requested route scope.
The opt-in review projection shares atomic rewrite and exact category matching.
It uses the admitted alternative root and original syntax directly. When admission
fails, the alternative analysis traces the cause on request using the finding that
blocked admission and the profile outcome from evaluation. It retains native
finding links and diagnostic spans, including when a presence rule controls the
overall decision. Review follows the original admission outcome. The structural
category query can still inspect the declaration when evaluation skipped admission.
Review folds residual tag sets after accepted choices and local availability, then
attributes immutable occurrence evidence and groups in a separate traversal.
Query-local budgets bound category work and emitted memberships. Choice parent links
preserve source paths without copying them for every occurrence.
Correction verification checks a pinned catalog against either the original
NuGet component data or a trusted subject supplied for a declared kind. Its
evidence travels beside the distribution decision. The optional CycloneDX evidence
projection preserves exact per-field JSON Pointers and coverage while sharing the
field reader, expression evaluator, presence traversal and conclusion comparison.
Both CycloneDX paths share document-wide entry, decoded text, evaluation work
and projected text ceilings. Detailed projection also spends work on retaining
field results and comparing causes. Equivalent computed facts share one `Causes`
entry per pointer. Different spans, source pointers and policy evidence remain
independent. Document traversal issues and license evidence limits have separate
diagnostics so aggregate count coverage remains distinct from license completion.
In-memory projection metadata follows the published finding
through evaluation copies and reconstruction. The standalone conclusion result
uses the same effective evaluation for action projection and aggregation.
Generic evidence sets project one occurrence with the full evidence result and
any designated pair attached. Linked occurrence records detach their evidence
when their key, evaluation values or finding instance changes. Each detailed
CycloneDX evidence row carries its analysis identity and original report index.
The detailed integrity check uses those links and the report's structure and
coverage. Both CycloneDX aggregators validate the report before filtering.
Aggregation groups the existing outcomes and action projections by exact policy
and profile. Projection and evaluation coverage remain visible even for an
empty selection.
