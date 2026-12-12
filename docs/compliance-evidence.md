# Evaluate attributed license evidence

`ComplianceEngine.EvaluateEvidence` evaluates one subject under one policy
and profile. Supply its primary license, an optional designated conclusion, and
any additional evidence. The
result keeps the individual assessments, the fixed pair's comparison and a
single effective decision. File inspection, source selection, interpretation,
and gathering external documents belong to the caller. For CycloneDX JSON use
the [CycloneDX adapter](compliance.md), which has its own field and pairing rules.

The [package README](../Spdx.Compliance/README.md) contains a runnable C#
example that prints the effective decision and coverage. To run both
consumer examples in this guide, use the repository's `--evidence` example
mode. It reports a verified NuGet-like choice and an incomplete font-face
assessment with a decisive presence denial.

## Construct the request

| Factory on `LicenseEvidence` | Input |
| --- | --- |
| `FromExpression(key, text)` | An exact SPDX expression field. Pass null for a missing field. Empty text, sentinels and malformed text keep the ordinary field semantics. |
| `FromParsed(key, expression)` | An existing successful parse and its entire original text, including outer whitespace. Policy parser ceilings still apply. |
| `FromIdentifier(key, identifier)` | An asserted SPDX license ID, retained verbatim and checked as an ID field. A complete parse of a malformed ID field can still supply presence facts. |
| `Uninterpreted(key, text)` | Acquired material such as an unclassified license statement or unrecognized URL. Text is optional. |
| `Unavailable(key)` | An occurrence the caller knows about but whose content could not be acquired. |

The positions in a request carry meaning.

- The primary is required. It supplies the declaration and any active choice
  route. With a designated conclusion its role must be `Declared` or
  `Unspecified`. With no conclusion any primary role is accepted.
- Set `LicenseEvidenceOptions.Conclusion` explicitly. Its role must be
  `Concluded` or `Unspecified`. The two fixed positions are treated as
  applicable. Both reject `NotApplicable`.
- Additional evidence is enumerated once in supplied order. Its role can be
  `Unspecified`, `Declared`, `Observed` or `Concluded`. An additional
  `Concluded` item remains additional. Mark additional evidence
  `Applicable` to evaluate it. The default `Unknown` applicability yields
  review without scanning the item. `NotApplicable` is retained without
  evaluation. An unavailable item in a fixed position or marked applicable
  makes source coverage incomplete.

Provide a unique nonblank ordinal `Key` for every admitted occurrence,
even when several occurrences contain identical text. Reuse an `OriginKey`
when occurrences come from the same origin. Use `Location` to describe a
field, record or file within that origin. Optional `ContentSha256` preserves
the supplied 64 hexadecimal digits. The caller verifies the content hash.
Keys, origins, locations and hashes carry attribution. They confer no trust,
perform no deduplication and do not establish reference scope.

Set `Document` on each occurrence when its SPDX reference scope is known.
`ComplianceContext` supplies the profile, reference evidence and delivery
inventory. Leave `ComplianceContext.Document`, `SelectedBranch` and
`OrSelections` unset for this operation. Use
`LicenseEvidenceOptions.Selection` for a `ConclusionSelection` tied to the
primary key, exact original text and original OR spans and operand indexes.
The same input and policy rules apply to prepared parses and text fields.

## Interpret the results

`Primary`, `ConclusionSource` and `AdditionalEvidence` expose
`LicenseEvidenceResult` for the admitted sources. Inspect `Status` beside
the optional independent `Evaluation` and `IsPresenceCheckComplete`.
`Evaluated` includes completed field errors. The availability and
applicability statuses explain skipped work, and `LimitExceeded` can occur
on an admitted source. A completed presence check can be unnecessary, for
example when the field contains no usable syntax.

`Conclusion` is the available `ConclusionEvaluation` for the designated
pair. The comparison ignores spacing and redundant grouping and flattens
adjacent operators of the same kind for comparison. It preserves operand
order, repetitions, plus suffixes and exact WITH pairings. Known identifiers
use catalogue casing in their own roles. Unknown spellings compare ordinally.
Matching reference components require the same nonnull ordinal document
identity. A scope mismatch can yield `ReferenceScopeUnverified` even if both
references resolve independently. Reference resolution and approval are
separate policy checks. Structural comparison does not apply Boolean
equivalence, policy aliases or domain-specific overlap rules.

The default `TrustMode` is `Audit`. It keeps a uniquely inferred choice
hypothetical. `AcceptUniqueSelection` adopts a verified unique reconstruction
under the same distribution policy and presence rules. A changed compound
conclusion can require an explicit selection. A selection that binds and
replays to the conclusion is accepted in either mode, and a selection can
also bind to a comparable primary with no designated conclusion. Check
`HasRequestedSelection` and `RequestedSelection` to distinguish a request
from admission and inspect the comparison and causes for its verification.
An open choice can remain after a verified partial selection.

A request counts as explicit even if the request itself exceeds the admission
budget. `HasRequestedSelection` then remains true and `RequestedSelection`
can be null. Inference stays disabled for every explicit request, including
an empty batch. A recorded `SelectionMismatch` identifies a disproved binding.
When syntax admission or a cumulative budget leaves the binding or
replay unavailable, inspect the limit causes and coverage. Established facts,
including an independent denial or a mismatch established before the stop,
can still determine the effective decision. See the
[persistence example](compliance.md#export-results-and-persist-a-choice) for
saving the exact request and rechecking it against a current scan.

Applicable additional SPDX sources compare to the **original** primary when
comparable. An `Observed` source can also agree with an accepted conclusion
when it did not match the primary. Check `PrimaryMatch` and
`ConclusionMatch` for the available comparisons. An additional source can
raise a conflict, an interpretation concern or a presence denial. Its
ordinary allow or deny stays independent of the primary decision. It supplies
no choice or permission for the active route.

`BaseEvaluation` reports the assessed fixed inputs when their work
completed, before additional evidence and caller completeness assertions.
Use `EffectiveEvaluation` and `EffectiveCause` for the combined decision,
and retain `Causes` for context. A presence denial can survive uncertainty
elsewhere. Rejected bindings, unresolved evidence or incomplete coverage
suppress effective actions. Inspect
[the precedence matrix](compliance-decisions.md#attributed-license-evidence-precedence)
before converting an outcome to workflow advice.

### Source coordinates

Each cause includes a zero-based `EvidenceIndex` in primary, optional
conclusion and additional order, with zero for the primary. A request-level
cause has no index. `EvidenceKey` is available for an attributed admitted
source. A cause can identify a skipped position without retaining its key.
`Finding.Span` and native diagnostic spans apply to the exact occurrence
text, in UTF-16 code units. For an exact field fragment, supply
`ExpressionStart` as its zero-based UTF-16 offset in the decoded source and
add it to the local span start to locate the finding in that source. This
offset is optional and applies only to expression or identifier text. Leave
it unset for inferred text. Preserve the caller's location separately for
byte-based or record-based provenance.

Presence causes expose `ProhibitedTerm` as the exact matched policy key.
Branch on the decision, reason, native diagnostic code or typed limit fields
as appropriate. Use `EffectiveEvaluation.ActionSourceKey` and
`ActionSourceText` with spans from `GetActionSummary()`. The finding source
and the action source can differ when a designated conclusion is present.

## Coverage and resource limits

`LicenseEvidenceOptions.IsSourceComplete` indicates that the caller supplied
all relevant evidence. `IsInputAnalysisComplete` indicates that the caller
finished its analysis of those inputs. Both default to true. For example, a
reader might acquire a font and all known sidecars yet only finish inspecting
some of its faces. Set the analysis flag false for that partial inspection.

`LicenseEvidenceCoverage` keeps those aspects alongside
`IsEnumerationComplete`, `IsEvaluationComplete` and
`IsComparisonComplete`. `IsComplete` requires all five. Coverage describes
completion of the request. An unresolved comparison, malformed declaration
or review can still be complete. `ProcessedCount` counts admitted occurrences
with results, including partial results. `TotalCount` is known when the
whole input was enumerated. `FirstSkippedIndex` identifies the first known
position omitted before a result could be reported.

The four `ComplianceLimits` values are positive inclusive ceilings for one call.

| Property | Default | Charged units |
| --- | ---: | --- |
| `MaxLicenseEvidenceEntries` | 40,000 | Primary, designated conclusion and all admitted additional entries, including entries skipped for applicability. |
| `MaxLicenseEvidenceCharacters` | 2,097,152 | UTF-16 units of keys, original text, locations, origin keys, digest strings and document identities. The requested selection's key and exact text also count here. |
| `MaxLicenseEvidenceWork` | 1,048,576 | Evaluation, presence scans, structural comparison, binding and retaining evidence. One source can consume multiple units. |
| `MaxLicenseEvidenceProjectedCharacters` | 16,777,216 | UTF-16 units of materialized text projections, such as expression text retained in findings. |

Policy parser ceilings also apply per expression. With a cumulative stop,
inspect `Causes` for `LicenseEvidenceLimitExceeded` information in the
cause's `Limit` property. It exposes `Kind`, the configured `Limit`,
the `ObservedLowerBound` that exceeded it and a source `Span` when
available. A native parser limit can be reported in a source evaluation
without a cumulative limit object. At the entry boundary, one lookahead
can detect an additional entry without accessing its value. An admitted
source can remain only partly evaluated.

An interrupted request retains the work already established. Read coverage
even when an established denial or invalidity remains effective. Keep
evidence for the same subject together when its cross-source checks matter.
Budget values bound individual growth dimensions of one call. Callers
control input acquisition, caller-owned data and parallelism. Cancellation
throws, as do invalid arguments such as duplicate admitted keys. Exceptions
from enumeration propagate.

### Read a partial result

This .NET 10 program deliberately sets the entry limit to two. The primary
and the first observation fit. The next observation triggers the limit.
The prohibition already found in the first observation remains decisive.
Inspect all causes to see why coverage is incomplete.

<!-- example: partial-evidence -->
```csharp
using System;
using System.IO;
using Spdx.Compliance;

using var input = new MemoryStream("""
    {"schemaVersion":2,"id":"example","allow":["MIT"],"globalProhibitions":["AGPL-3.0-only"]}
    """u8.ToArray());
var policy = CompliancePolicy.Load(input);
var primary = LicenseEvidence.FromExpression("manifest", "MIT");
var notice = LicenseEvidence.FromIdentifier("notice", "AGPL-3.0-only") with {
    Role = LicenseEvidenceRole.Observed,
    Applicability = LicenseEvidenceApplicability.Applicable
};
var extra = LicenseEvidence.Unavailable("attachment");
var result = ComplianceEngine.EvaluateEvidence(primary, policy, [notice, extra],
    limits: new ComplianceLimits { MaxLicenseEvidenceEntries = 2 });
var cause = result.EffectiveCause;
Console.WriteLine($"{cause.Finding.Decision} / {cause.Finding.Reason} at {cause.EvidenceKey}");
Console.WriteLine($"Complete = {result.IsComplete}, processed = {result.Coverage.ProcessedCount}");
foreach(var item in result.Causes) {
    if(item.Limit is { } limit)
        Console.WriteLine($"{limit.Kind} limit {limit.Limit}, observed at least {limit.ObservedLowerBound}");
}
```

Expected output

```text
Deny / ProhibitedPresence at notice
Complete = False, processed = 2
Entries limit 2, observed at least 3
```

## Aggregate and run the examples

Call `result.ToOccurrence(subjectKey)` once per evaluated subject. The
aggregate occurrence key is unique across that aggregate and independent of
the keys within each request. `ComplianceAggregator.Aggregate` retains the
full result in the occurrence's `EvidenceEvaluation`, groups by exact policy
and profile and uses effective decisions and actions. Inspect included and
excluded occurrences alongside aggregate completeness. Filtering does not
remove an incomplete occurrence's effect on coverage. Set
`sourceIsComplete: false` when upstream omitted subjects. The aggregate then
has an unknown `TotalOccurrenceCount`.

Run the [NuGet-like and font-like examples](../Spdx.Compliance.Examples/EvidenceSetExample.cs)
from the repository root with the .NET 10 SDK. Both use in-memory fixtures
and the library's public APIs.

```powershell
dotnet run --project Spdx.Compliance.Examples -- --evidence
```

```text
Package: Allow / InferredSelection
Font face: Deny / ProhibitedPresence
Aggregate: 2 occurrences, complete = False
```

- The NuGet-like example supplies the original nuspec expression, designates
  a release record's MIT conclusion and keeps a recognized LICENSE file as
  an observation. A policy that denies GPL as an ordinary alternative can
  accept the unique MIT route. The observation agrees with that accepted
  conclusion.
- The font-like example reuses parsed name ID 13 for one face and marks
  separately acquired metadata applicable to it. A known missing license
  document and unfinished caller analysis leave separate coverage flags.
  The applicable metadata establishes a presence denial, while the other
  face's evidence stays visible as inapplicable.

In a consumer, map exact reader fields and proven interpretations into the
factories. Preserve face or component identity and shared origins when
gathering evidence. Keep natural-language recognition, ownership, applicability
and domain-specific conflict detection in the consumer. A recognition supplies
evidence to the engine under the selected policy. Approval follows from the
policy decision and the caller's distribution process.
