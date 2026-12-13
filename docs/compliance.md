# Component license policy

`Spdx.Compliance` is a .NET 10 library for evaluating SPDX license fields,
[attributed evidence sets](compliance-evidence.md) and CycloneDX 1.6 JSON
against an explicit distribution policy. It uses `Spdx.Expressions` for syntax,
catalogue lookup and reference resolution, and `NuGet.Versioning` for correction
selectors. All operations work offline. Applications acquire policies, definitions,
inventories, correction catalogs and SBOMs at their own I/O boundary.

Install Spdx.Compliance 0.6.0 in your .NET 10 project.

```shell
dotnet add package Spdx.Compliance --version 0.6.0 --source https://api.nuget.org/v3/index.json
```

For distribution status and artifact checksums, see
[NuGet](https://www.nuget.org/packages/Spdx.Compliance/0.6.0) and the
[tagged release](https://github.com/DmitryGaravsky/Spdx.Expressions/releases/tag/compliance-v0.6.0).
See [Testing](testing.md) for local verification.

## Operations

| Operation | Result |
| --- | --- |
| `CompliancePolicy.Load(policyStream, correctionCatalog, limits, cancellationToken)` | Immutable, schema-validated policy. Its identity includes the policy identifier, schema version and SHA-256 of the original bytes, plus the catalog digest when configured. |
| [`policy.GetNamedLicenseRules()`](#inspect-named-license-rules) | Immutable groups of exact names, license spellings and owners in policy order. |
| `policy.VerifyCorrection(assertion, subject, cancellationToken)` | Independent verification of a schema 2 subject selector, with catalog provenance, applicability and claim status. |
| `ComplianceEngine.Evaluate(expression, policy, context, cancellationToken)` | Original text, requested and effective profiles, policy and SPDX registry identities, completion flag and a `ComplianceFinding` with the decision, stable reason, original UTF-16 spans and available evidence. |
| `ComplianceEngine.EvaluateParsed(expression, policy, context, cancellationToken)` | The same policy evaluation using a successful `SpdxParsedExpression` and its original source. |
| `ComplianceEngine.AnalyzeAlternatives(expression, policy, context, cancellationToken)` or `AnalyzeParsedAlternatives` | Ordinary evaluation and local and overall route availability. Query a verified route or a ranked recommendation for a new choice. |
| `alternativeAnalysis.GetCategoryAnalysis(options, cancellationToken)` | Original atomic occurrences, category rule matches and possible and required categories in an explicit route scope. |
| `alternativeAnalysis.GetReviewConcerns(options, cancellationToken)` | Residual concern groups after accepted choices and local availability, with original occurrences, choice provenance and typed gaps. |
| `selectionSet.ApplySelections(expression, cancellationToken)` | A policy-independent residual view over the original syntax nodes, or null if the batch fails to bind. |
| `ComplianceEngine.CompareConclusion(declaration, conclusion, registry, selection, cancellationToken)` | Structural relationship, both original sources, exact registry identity and any supplied or inferred replay. |
| `ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, context, trustMode, selection, cancellationToken)` | Independent policy evaluations, hypothetical replay, effective decision, source-specific causes and effective actions. |
| `ComplianceEngine.EvaluateEvidence(primary, policy, additionalEvidence, options, context, limits, cancellationToken)` | Independently attributed sources, an optional designated conclusion comparison, an effective policy decision, decisive and retained causes, and coverage with typed limit details. See [License evidence sets](compliance-evidence.md). |
| `CycloneDxComplianceAnalyzer.Analyze(document, policy, context, limits, contextForComponent, cancellationToken)` | Immutable per-occurrence findings with JSON Pointer, role, component name/version/type, bom-ref, PURL, raw declaration and observations, evaluation and optional correction check. |
| `CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, options, context, limits, contextForComponent, optionsForComponent, cancellationToken)` | The report and aligned per-occurrence evidence with original field pointers, comparisons, causes, coverage and action coordinates. |
| `ComplianceAggregator.Aggregate(occurrences, include, sourceIsComplete, cancellationToken)` | Filtered source-identified evaluations with coverage, policy and outcome groups, and current and contingent actions. |
| `ComplianceAggregator.AggregateCycloneDx(report, include, cancellationToken)` or `AggregateDetailedCycloneDx` | The same summary over validated CycloneDX reports, retaining occurrence pointers, roles and document diagnostics. The detailed operation also retains per-field evidence. |

Stream operations start at their current position, accept non-seekable streams and leave
them open. JSON inputs are UTF-8 with an optional BOM. The BOM is included in the hash.
An unsupported CycloneDX version, malformed JSON or duplicate JSON property produces an
incomplete report with a typed issue. Invalid policy or catalog configuration throws
`CompliancePolicyException` with an error category. Stream I/O failures and cancellation
propagate. Synchronous blocking reads are cancellable between read calls.

The default limits are 16 MiB per stream, 64 JSON levels and 10,000 component occurrences.
Structural diagnostics have the same count ceiling plus one truncation marker. The
policy can set an expression limit up to 65,536 UTF-16 code units, alongside the native
parser's identifier length, token, node and nesting limits. See
[CycloneDX limits and coverage](#cyclonedx-limits-and-coverage) for report-wide budgets.
An `IsComplete` report indicates that the supported projection was evaluated. It can
contain `Invalid`, `Deny`, `Review`, `Unknown` and `Conditional` findings.

`ComplianceEvaluation.RegistryIdentity` is available on ordinary, parsed and component
evaluations even without a conclusion comparison. It identifies the embedded SPDX
licenses and exceptions by version and SHA-256. `CompareConclusion` separately records
the registry supplied by the caller in `ConclusionComparison.Registry`.

`EvaluateParsed` applies the configured profile's evaluation rules, including reference
resolution, presence checks and selections, without reparsing the source. It checks full
original length including padding, identifier length, tokens, nodes and parenthesis depth
against the same budgets as `Evaluate`. A limit finding exposes the native
`SpdxDiagnostic` in `Finding.Diagnostics` or in the child of a selection mismatch.
Use its `Limit` property for the kind, ceiling, measured value and span. Parsed evaluation
uses the original parse's exact measurements, so the first reported ceiling or position
can differ from a fresh parse that stops early. System.Text.Json retains the existing
diagnostic fields. Serialize the typed limit separately when needed.

CycloneDX projection visits the metadata subject, top-level components and metadata tool
components in that order, descending through each component's `components` array.
A descendant of a tool also has the `Tool` role. Identical package coordinates and even
repeated bom-refs remain independent occurrences. Product counts include the metadata
subject. Legacy tool records and tool services are outside the component projection.
The adapter evaluates component licenses and performs no full CycloneDX schema
validation. `JsonElement.ValueKind` distinguishes an absent field (`Undefined`) from
a literal JSON `null`. Both raw license values remain available after the input stream
closes. A per-occurrence callback can replace the shared context, for example to supply
a choice keyed by the JSON Pointer. Pass `OrSelections` through that callback for the
specific occurrence. The analyzer rejects an OR selection set on the shared context and
requires per-occurrence legacy branches for detailed or verification-enabled analysis.

## Policy JSON versions 1 and 2

`schemaVersion` must be `1` or `2` and `id` must identify the policy. All other top-level
properties are optional. Property names are case-sensitive. Unknown properties and
duplicate keys are rejected. SPDX rule identifiers are canonicalized against the
embedded SPDX catalogue. Profile names, names of licenses and owners, correction
labels and file paths match ordinally. Conflicting decisions and duplicate rules
for the same canonical term or exact pair are rejected.

| Property | Value |
| --- | --- |
| `allow`, `deny` | Arrays of known simple SPDX IDs. An adjacent `+` is part of an exact rule. |
| `allowExactPairs`, `denyExactPairs` | Arrays of SPDX `license WITH exception` expressions containing known IDs. |
| `profiles` | Object mapping profile names to presence-ban arrays or, in schema 2, flat override objects. Schema 2 presence rules can include exact WITH pairs. |
| `globalProhibitions` | Schema 2 only. Array of known exact license terms and WITH pairs prohibited anywhere in the scanned input for every profile. |
| `notice` | One obligation for a nondeprecated license with no simple allow/deny rule. Supply `license`, slash-separated relative `file` and expected `sha256`. |
| `notices` | Schema 2 only. Array of requirement objects containing `terms`, `file` and `sha256`. A file can cover several exact terms, and each term can require several files. |
| `referenceApprovals` | Array of objects containing `document`, a local `id` including `LicenseRef-`, and `sha256` of the original UTF-8 definition. Multiple distinct reviewed digests for one document and identifier are permitted. |
| `namedLicenses` | Array of alias groups. Each has `names` and optionally `owner` or a simple SPDX `license`. A group with only names routes to ownership review. A mapped SPDX term goes through the same policy and presence checks as an expression. |
| `maxExpressionCharacters` | Positive integer expression length ceiling. The default and maximum are 65,536. |
| `correctionProperties` | Object with distinct `id` and `source` marker property names in the component's `properties` array. |
| `correctionPropertiesByKind` | Schema 2 only. Object mapping non-NuGet artifact kinds to distinct `id` and `source` marker property names. Used for explicitly typed CycloneDX claims. |
| `correctionCatalog` | Object with expected `sha256` and ordinal `source` label. Requires marker configuration and a caller-opened catalog stream. |
| `pendingCorrections` | Optional legacy routing entries with `package` (versioned NuGet PURL), `license` and correction `id`. Used only without a pinned catalog. A matching, otherwise unlisted license with one ID and one nonempty source becomes `Conditional / CorrectionUnconfirmed`. |
| `preferredLicenses` | Schema 2 only. Ordered array of known, nondeprecated SPDX license IDs. Rank zero is first. Omit the property or use an empty array to disable the default ranking. |
| `verifyConclusions` | Schema 2 only. An optional Boolean. `true` defaults CycloneDX to accepting eligible unique conclusions and checking presence across the occurrence's license evidence. `false` and omission use the original primary-field and observation comparison rules in `Analyze`. |
| `termAliases` | Schema 2 only. Object mapping a known deprecated license ID or exact plus term to a known exact license term or WITH pair. |
| `termCategories` | Schema 2 only. Object mapping known exact license terms or WITH pairs to arrays of ordinal category IDs. An empty array records an explicit classification with no tags. |

Use `schemaVersion: 2` to configure preferences, CycloneDX verification, exact term aliases,
exact WITH presence bans, categories, profile overrides or multiple notices. The policy
identity records the loaded version and exact bytes.

```json
{
  "schemaVersion": 2,
  "id": "example",
  "allow": ["Apache-2.0", "MIT"],
  "preferredLicenses": ["MIT", "Apache-2.0"],
  "verifyConclusions": true
}
```

The loader canonicalizes preference IDs and rejects duplicates after
canonicalization. The property must be an array when supplied. Explicit
`null`, non-ID entries, deprecated IDs and use of the property in schema 1
produce `CompliancePolicyException` with `InvalidPolicy`. A ranking can
include a denied or notice-backed ID. Eligibility uses the evaluated rules
and evidence.

`verifyConclusions` must be a Boolean if present. Explicit `null` and any use under
schema 1 produce `InvalidPolicy`. The setting applies to CycloneDX. In-memory
`EvaluateConclusion` continues to use its explicit trust mode.

### Inspect named license rules

Starting with 0.6.0, `policy.GetNamedLicenseRules()` returns an
`ImmutableArray<ComplianceNamedLicenseRule>` for either policy schema.
An omitted, null or empty `namedLicenses` list yields an empty array. Each call
reads the same immutable snapshot, including after the policy stream closes.
The method leaves the default JSON representation of the policy unchanged.

For example, consider these entries in a policy.

```json
{
  "schemaVersion": 2,
  "id": "name-example",
  "namedLicenses": [
    { "names": ["The MIT License", "MIT License"], "license": "mit" },
    { "names": ["Example Terms"], "owner": "Example" },
    { "names": ["Terms under review"] }
  ]
}
```

| Group | `Names` in order | `DeclaredLicense` | `License` | `Owner` |
| --- | --- | --- | --- | --- |
| 1 | The MIT License, MIT License | `mit` | `MIT` | null |
| 2 | Example Terms | null | null | Example |
| 3 | Terms under review | null | null | null |

The loader preserves the decoded strings and group boundaries, even when two
groups map to the same term. `License` uses catalogue spelling and retains any
`+` suffix before [term alias rules](#exact-term-aliases-and-categories) apply.
Use `DeclaredLicense` when a caller requires canonical spelling in the input.
A mapping alone grants no permission. An expected owner still needs independent
ownership evidence.

Name comparison is ordinal. The loader rejects an exact duplicate anywhere in
the list. It accepts distinct spellings such as `Example` and `EXAMPLE`.
An application that ignores case should check for collisions across all groups
before accepting an index. Its comparer leaves native CycloneDX evaluation unchanged.

Run the [strict index example](../Spdx.Compliance.Examples/NamedLicenseExample.cs)
from the checkout to see how a caller checks its configuration and handles a
name such as `  mit in EXAMPLE form  `. It prints the ordered groups, finds
`MIT` after trimming the input, and reports why it rejects each invalid index.

```shell
dotnet run --project Spdx.Compliance.Examples -c Release -- --named-licenses
```

### Migrate a schema 1 policy

The following legacy policy allows MIT, denies distribution under GPL-3.0-only
and bans the presence of that ID under the `strict` profile.

```json
{
  "schemaVersion": 1,
  "id": "distribution",
  "allow": ["MIT"],
  "deny": ["GPL-3.0-only"],
  "profiles": { "strict": ["GPL-3.0-only"] }
}
```

Change `schemaVersion` to `2` to use the additive fields. Keep the existing rules
and profile arrays. A version 1 reader rejects the new schema number. Schema 2
uses legacy CycloneDX interpretation when `verifyConclusions` is omitted or false.
This example enables recommendations and verified conclusion handling independently.

```json
{
  "schemaVersion": 2,
  "id": "distribution",
  "allow": ["MIT"],
  "deny": ["GPL-3.0-only"],
  "profiles": { "strict": ["GPL-3.0-only"] },
  "preferredLicenses": ["MIT"],
  "verifyConclusions": true
}
```

Use `AnalyzeDetailed` in `Audit` mode to inspect inferred replays before enabling
acceptance. Set `CheckAllEvidencePresence` explicitly for the whole-evidence rule
you want while evaluating the migration. Both members of an eligible replay pair
are always checked against applicable presence rules. Schema 1 profile arrays and
singular `notice` rules can still be used with schema 2. Compare policy results by
evidence and outcome when migrating because the exact policy bytes change its identity.

For example, the second component in the [JSON example](#inspect-machine-readable-evidence)
has a concluded MIT at `/components/1/licenses/0/license/id` and the declared
`MIT OR MIT` at `/components/1/evidence/licenses/0/expression`. If your records
identify the second MIT as the agreed choice, bind operand index 1 at the original
OR span (start 0, length 10) to the observed expression pointer and decoded text.
Use the per-occurrence options callback when migrating a recorded choice. The
older per-occurrence `ComplianceContext.OrSelections` still targets the primary field.

```csharp
const string observed = "/components/1/evidence/licenses/0/expression";
var batch = new OrSelectionSet("MIT OR MIT", [new OrSelection(0, 10, 1)]);
var selection = new ConclusionSelection(observed, batch);
var audit = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.Audit };
var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, audit,
    optionsForComponent: occurrence =>
        occurrence.Pointer == "/components/1" ? new() { Selection = selection } : null);
```

In the example, this produces `SuppliedSelection` and `Allow / ChoiceAllowed`
under the default profile. Persist the original coordinates and apply a binding
only to the same occurrence. With a different target, stale text or invalid span
the binding is rejected when disproved. An exhausted budget can leave it unavailable.

### Exact term aliases and categories

The following schema 2 policy uses caller-assigned category IDs.

```json
{
  "schemaVersion": 2,
  "id": "reviewed-migrations",
  "allow": ["MIT", "GPL-2.0-or-later"],
  "allowExactPairs": ["GPL-2.0-only WITH Classpath-exception-2.0"],
  "termAliases": {
    "GPL-2.0+": "GPL-2.0-or-later",
    "GPL-2.0-with-classpath-exception": "GPL-2.0-only WITH Classpath-exception-2.0"
  },
  "termCategories": {
    "MIT": [],
    "GPL-2.0-only": ["copyleft"],
    "GPL-2.0-only WITH Classpath-exception-2.0": ["exception qualifier"],
    "GPL-2.0-or-later": ["copyleft"]
  }
}
```

Both properties require JSON objects when present. Keys and alias targets use known SPDX
identifiers, canonicalized in their license and exception roles. Plus is part of the key.
Groups, compound expressions and license references are invalid rule terms. The loader
rejects duplicate canonical keys, alias identities, chains, cycles and contradicting exact
decisions between a source term and its target. Category IDs match ordinally and must be
nonempty, without outer whitespace or duplicates within a term. The default
`ComplianceLimits.MaxCategoryMemberships` is 1,024. Each ID-to-term membership and each
explicitly empty entry counts once. Exceeding the ceiling produces `InputLimit`.

An alias uses the canonical key in the exact policy snapshot and applies once.
`ComplianceFinding.TermAlias` gives the canonical original term, rule source and
target, effective term and original license deprecation flag. The finding's text and
UTF-16 spans use the original declaration. Aliases can migrate deprecated spellings
through explicit policy review. The effective term is subject to its own policy decision,
including deprecation, exact WITH authorization or a required notice. The
[decision rules](compliance-decisions.md#term-rewrites-and-presence) cover denial and stacked
exceptions. `namedLicenses` remains the separate lookup for human-readable names. Structural
comparison and OR replay use the original syntax.

```csharp
var alternatives = ComplianceEngine.AnalyzeAlternatives(
    "MIT OR GPL-2.0-with-classpath-exception", policy);
var structural = alternatives.GetCategoryAnalysis();
var allowed = alternatives.GetCategoryAnalysis(new() {
    RouteScope = ComplianceCategoryRouteScope.Allowed,
    IgnoredComparisonCategories = ["exception qualifier"]
});
```

The category tree retains groups, nested ORs and every atomic occurrence in source
order. A WITH occurrence keeps separate matches for its left term and exact pair. Matches
can come from the original form, effective form or both. An explicit empty classification
sets `IsClassified`. An unknown ID, a reference or a WITH with only a left-term match
stays unclassified. The analysis retains inactive occurrences and their matches.
`IgnoredComparisonCategories` affects `IsMixedChoice` alone. The tree and category sets
retain all configured tags. See [category route semantics](compliance-decisions.md#category-route-semantics).

### Reference and delivery evidence

Reference evidence uses exact definition bytes and a `ComplianceReferenceEvidence`
index with available document identities and native `SpdxDocumentBinding` values.
A matching definition digest alone is insufficient. The approval must name the
resolved target document and local LicenseRef ID. Successful native lookup is visible
whether or not the definition has an approval.

`NoticeDelivery` snapshots a trusted file-to-SHA-256 inventory for one delivery.
Completeness is a caller assertion about which paths are known to be absent.
`PackageOwnership` snapshots an independently confirmed, exact versioned NuGet PURL
to owner mapping. The component name and version must agree with its PURL before
ownership evidence applies. A name or prefix in a component never establishes ownership.

### Profile overrides and multiple notices

Schema 1 presence-ban arrays remain valid in schema 2. To migrate a singular notice to
the plural format, set `schemaVersion` to `2`, remove `notice` and put its license
in the `terms` array of a requirement in `notices`. The two top-level fields are
mutually exclusive. This example adds a second required file for OFL-1.1 and applies a
separate allow list and preference order when evaluating the `distribution` profile.

```json
{
  "schemaVersion": 2,
  "id": "delivery-example",
  "allow": ["MIT", "Apache-2.0"],
  "globalProhibitions": ["AGPL-3.0-only"],
  "profiles": {
    "strict": ["GPL-3.0-only"],
    "distribution": {
      "allow": ["MIT"],
      "preferredLicenses": ["MIT"]
    }
  },
  "notices": [
    {
      "terms": ["OFL-1.1", "MIT"],
      "file": "licenses/NOTICE",
      "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
      "terms": ["OFL-1.1"],
      "file": "licenses/Attributions.txt",
      "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  ]
}
```

In an override object, `allow`, `deny`, `allowExactPairs`, `denyExactPairs`,
`preferredLicenses` and `notices` replace their respective base lists in full.
Omission inherits the top-level setting. An empty array clears it. An explicit
`notices` list also replaces an inherited singular `notice`. An optional
`prohibitions` array adds presence rules for this profile alone. An override
named `default` affects only requests for `default`. Every named profile inherits
directly from the top-level policy, with its own local presence list. Global
prohibitions apply even when a profile clears its local rules or the requested
name is missing from the policy.

The loader checks the base rules and every effective combination before accepting
the policy. For example, an override that denies an inherited allowed term must
replace the inherited allow list. It must also remove any inherited requirement
for that denied term. Rankings can include ineligible IDs. Recommendations use
the effective profile's ranking unless the caller supplies one for that query.
The evaluation reports the requested `Profile` and the matched schema 2
`EffectiveProfile`. Pair the latter with the policy identity to identify the
effective rules. A missing profile has no effective name and cannot authorize
distribution. Global prohibitions can still deny a completely parsed source.
Loading uses `ComplianceLimits.MaxEffectivePolicyChecks` (1,000,000 by default)
to bound validation across merged profiles.

Each notice entry has a nonempty `terms` array of known exact licenses or WITH
pairs. The engine resolves policy aliases once and retains both configured and
effective terms. A notice-backed current simple ID can be allowed once its
files verify, including when it also appears in `allow`. A plus term or an exact
WITH pair must have its own effective allow rule. The complete pair and its
left license have separate requirements. Denied terms cannot have notice
requirements. The loader rejects duplicate effective term and file combinations
and conflicting digests for a path within each effective profile.
`ComplianceLimits.MaxNoticeRequirementsPerTerm` defaults to 64.

Paths are ordinal and case-sensitive, use `/` as the separator and have no
empty, `.` or `..` segments. SHA-256 text is compared case-insensitively and
stored in lowercase. Each evaluation checks only the inventory passed in its
context. Use a separate context and inventory for each delivery. Findings expose
`NoticeRequirements` in policy order for every evaluated term, including terms
on inactive alternatives. Each item carries the exact terms, delivery ID,
path, expected and observed hashes, completeness and its own status. The
singular rule continues to expose `Notice`.

The action summary groups pending file checks within the evaluation by delivery,
path and digest. A check with a mandatory source is current. Otherwise it is
contingent on any of its listed choice paths. `ComplianceAction.NoticeSources`
retains the original finding, requirement and choice path for every contributing
occurrence. See the [notice decision and action ordering](compliance-decisions.md#delivery-requirements).

## Decision and evidence rules

The [stable decision contract](compliance-decisions.md) defines the operator tables, whole-input outcomes and when a branch condition becomes a current action.

| Input or rule | Decision and reason |
| --- | --- |
| Missing field / empty CycloneDX array | `Unknown / FieldMissing` or `Unknown / NoLicenseEntries` |
| Empty string / whitespace-only expression | `Invalid / FieldEmpty` or `Invalid / InvalidSyntax` |
| `NONE` / `NOASSERTION` in an expression slot | `Review / FieldNone` or `Unknown / FieldNoassertion` |
| Invalid expression syntax / expression limit | `Invalid / InvalidSyntax` or incomplete `Unknown / LimitExceeded`, with native diagnostics where available |
| Unsupported declaration shape / multiple entries | `Invalid / WrongField` or `Review / MultipleEntries`. A CycloneDX `license.id` requires a known SPDX ID; custom references, operators and sentinels belong in the expression slot. |
| Named or file-only terms | `Review / NamedTerms` or `Review / FileOnly` without an applicable alias. Ownership confirmation or absence produces `OwnershipConfirmed` or `OwnershipUnconfirmed`. |
| Unknown / deprecated / unlisted SPDX ID | `Review / UnknownId`, `DeprecatedId` or `NoPolicyRule`. Explicit denial can apply to a deprecated ID. |
| Or-later suffix | Match only an exact `+` rule. Otherwise a known ID gives `Review / OrLaterUnlisted`, with deprecation recorded separately. |
| `WITH` | Use the complete pair. An unlisted pair requires review, even when the simple license has a rule. |
| Reference | `Review` when unresolved or resolved without a matching approval, `Allow / ReferenceApproved` for a matching approval. |
| Notice | `Allow / NoticeVerified` for the expected digest, `Deny / NoticeMismatch` for a different digest, `Deny / NoticeMissing` for absence from a complete inventory, and `Conditional / NoticeUnverified` for unverified absence. |
| Unknown profile | An admitted source gives `Review / ProfileUnconfigured` unless a global presence ban denies it. |
| Conflicting observed declaration | A conflict normally gives `Review / SourceConflict`, with existing denials and invalid outcomes retained. The legacy path records the first conflicting license text. Combined evaluation retains source-specific causes. File-only references remain available in the raw observations. |

An AND evaluates every operand. Among reachable operands, denial takes precedence,
followed by review, an open condition, and then all operands allowed. An OR with
an eligible alternative requires an explicit choice and returns `Conditional` if
none was supplied. If every alternative is denied, the OR is denied. Other ORs with
no eligible alternative require review. A selected OR uses the selected child's
decision. Allow and Deny receive the reasons `ChoiceAllowed` and `ChoiceDenied`.
The tree retains every branch, group, source span and its evidence, including obligations
on inactive branches. Only the selected route contributes obligations. A presence ban
examines the entire declaration, including WITH operands and unselected branches.
A bare presence-ban ID also covers that ID with `+`. A detected ban takes precedence
over a selection result and retains it as a child finding.

### Verifying a conclusion in CycloneDX

The adapter can compare one primary SPDX ID or expression marked `concluded`
against one substantive observed SPDX ID or expression marked `declared` on
the same component. Put acknowledgements inside `license` for IDs and next to
`expression` for expressions. File-only names remain available as observations
alongside the comparison. Conflicting placement, multiple substantive observations,
malformed fields and exhausted scans prevent acceptance. Ordinary missing evidence
retains the primary-field outcome.

Use `AnalyzeDetailed` and supply `CycloneDxEvidenceOptions` to override
`ConclusionMode` and `CheckAllEvidencePresence` independently. `Legacy`
uses the original comparison rules. `Audit` exposes a unique hypothetical
replay and leaves the disagreement open. `AcceptUniqueSelection` permits a
unique reconstructed choice to count as recorded. Both comparison modes accept
a valid explicit selection whose residual agrees with the conclusion.
Both sides of an eligible pair undergo presence checks, including discarded
alternatives and original and rewritten alias bases. `CheckAllEvidencePresence`
extends this coverage to unrelated fields. Unspecified values inherit from
the policy. The occurrence callback can override either value again.
Preferences apply only to new recommendations.

To replay a choice, return a `CycloneDxOccurrenceOptions` with a
`ConclusionSelection` from `optionsForComponent`. Use the original expression
or ID field's exact JSON Pointer and supply the original decoded string and
OR spans. An eligible pair targets the observed declaration even when a budget
prevents comparison. A standalone replay targets the primary field. Legacy
choices from `contextForComponent` always target
the primary field. Mixing legacy and source-bound choices yields
`SelectionMismatch`. A selection whose binding cannot be checked within the
budget leaves an incomplete `LimitExceeded` assessment. A disproved binding
records `SelectionMismatch` even with incomplete work. The adapter can rule out
impossible field pointers and invalid batches for admitted fields before the
remaining observations are available. A possible batch waits until the source's
role is established. Independently established
denials keep their precedence in either case. An asserted `ComplianceContext.Document` supplies the common
reference scope for both fields. Choose the scope using evidence outside the JSON.

For `MIT OR GPL-3.0-only` declared and MIT concluded, the verification preset
accepts MIT under a profile that allows it. A profile that bans GPL-3.0-only
presence denies the same occurrence and retains the verified relationship.
For `MIT AND GPL-3.0-only` declared and MIT concluded under an ordinary GPL deny
rule, an eligible comparison preserves `Deny / AndDenied` at the observed
declaration's pointer. `SourceConflict` remains visible and suppresses action
guidance. The same precedence applies if the conclusion exceeds a budget or if
a supplied OR choice leaves a mandatory denied operand and the residual still
conflicts. An ordinary denial in an observation
outside an eligible pair remains independent of the primary decision.
The [decision contract](compliance-decisions.md#cyclonedx-evidence-precedence)
specifies how the adapter reconciles comparison, policy and correction results.

`AnalyzeDetailed` retains each field's raw value and containing entry after
the stream closes. `EffectiveCause.Pointer` locates the decisive fact, which
can be a correction claim on the component or a budget cause on a collection.
For both report APIs and their CycloneDX aggregates, `Evaluation.SourceKey`
locates the decoded `SourceText` used for finding-tree spans, including trees
inside correction wrappers. `Evaluation.ActionSourceKey` and the detailed
`ActionSourcePointer` locate effective action spans when advice is eligible.
Spans are offsets in decoded UTF-16 strings. The raw `Declaration` always
contains the primary licenses property.

### CycloneDX limits and coverage

Both `Analyze` and `AnalyzeDetailed` share four positive, inclusive
`ComplianceLimits` ceilings across a document. The counters carry across the
metadata subject, product components and tools. Each occurrence consumes its
own share, even when its license or package identity repeats.

| Property | Default | Charged units | Effect on exhaustion |
| --- | ---: | --- | --- |
| `MaxLicenseEvidenceEntries` | 40,000 | Entries visited in primary and observed license arrays, including malformed entries. | Stop assessing further license array entries. Keep traversing components within the document limits. |
| `MaxLicenseEvidenceCharacters` | 2,097,152 | Decoded UTF-16 code units of license expressions, IDs and names. | Skip the field that does not fit. Its length leaves the remaining allowance available to shorter fields. |
| `MaxLicenseEvidenceWork` | 1,048,576 | License processing work including rule and reference checks, comparison, replay, correction checks and retaining detailed evidence. | Stop further license evidence work and report later components with incomplete evaluations. |
| `MaxLicenseEvidenceProjectedCharacters` | 16,777,216 | UTF-16 code units materialized in operand and related text, including text used for legacy comparison and display. | Stop creating new license projections. Retain available facts and allow presence checks on admitted syntax within the remaining work budget. Report later components with incomplete evaluations. |

These are per-analysis budgets. Work units can change with the implementation.
Detailed output can consume more work than the ordinary report. Stream bytes,
JSON depth and component and structural issue counts have separate ceilings.
The component callbacks still run for retained occurrences. Callers control
their callback work, input acquisition and concurrency.

`ComponentCompliance.Declaration` and `ObservedLicenses` retain the original
values after budget stops, including skipped entries. Detailed `Sources`
includes fields whose independent results were retained. Read the raw collections
to inspect skipped values. Earlier completed occurrences keep their outcomes.
Within an affected occurrence, established denials and invalidity can remain
decisive. Exhausted evidence work leaves the occurrence incomplete and suppresses
effective advice. A completed scan can still contain invalid or ambiguous
evidence. Read local coverage and overall report completeness before using a decision.

| Diagnostic | Where to read it |
| --- | --- |
| Document acquisition, structure or traversal issue | `CycloneDxReport.Issues` and `CycloneDxAggregate.Issues`. Each issue has `Code`, `Pointer` and `Message`. The empty pointer denotes the document. For byte, depth and finding limits, read `Limit` and `ObservedLowerBound`. |
| Cumulative license evidence limit | `CycloneDxReport.EvidenceLimits`, `CycloneDxAggregate.EvidenceLimits` and the affected detailed occurrence's `Coverage.Limits`. Each `CycloneDxEvidenceLimit` has the originating `ComponentPointer`, the most precise available `Pointer` and a typed `Limit`. |
| Native parser or local field limit | The attempted field's finding and detailed causes when available. Inspect native diagnostics for typed parser limits and their decoded-text spans. The policy's `maxExpressionCharacters` also bounds `license.name` before name lookup. An overlong name produces a local `LimitExceeded` and can set `FirstSkippedPointer`. |

The cumulative limit records its `Kind`, configured `Limit`,
`ObservedLowerBound` and a field-local UTF-16 `Span` when available.
Entry, work and projection exhaustion each report the first relevant document
location. Character exhaustion reports the first affected field in each occurrence.
Later affected occurrences can share the original exhaustion diagnostic. Their
`FirstSkippedPointer` identifies where the stop affected them locally.
A native limit can leave coverage incomplete without a cumulative diagnostic.
Document issues can make the aggregate total unknown even if reported occurrences
are complete. License evidence limits can leave the total known.

### Recording OR choices

Enumerate the first evaluation's findings with `Kind == SpdxExpressionKind.Or`. For
each OR, its `Span` identifies the node and its `Children` contains every direct
alternative in original source order. Create an `OrSelection` from that UTF-16 span
and a zero-based index in `Children`. Indices can select denied alternatives and
distinguish repeated text. `Choices` is a display list of eligible text for an open
OR. `SelectedIndex` and `Selection` on a selected OR identify the applied operand.

Pass `new OrSelectionSet(originalDeclaration, selections)` as
`ComplianceContext.OrSelections` to re-evaluate. The source string must match
ordinally, including casing, whitespace and parentheses. Changing source text
requires a new binding. Policy and evidence can change while the binding stays valid.

AND activates every operand. A selected OR activates only its chosen operand. An open
OR keeps all alternatives visible and permits no selections under it. Choices under
independent AND operands can be recorded together or left open. A nested OR can
be selected in the same batch as its ancestor. The evaluator validates top-down
regardless of the order of the entries. A batch with no entries and matching text
leaves every OR open. A set accepts at most 8,192 entries.

When the required source and syntax are available, duplicate spans, non-OR spans,
out-of-range indices, changed source text, mixed selection modes and selections
under open or unselected ancestors yield `Invalid / SelectionMismatch`. A rejected
batch applies none of its entries. If a budget prevents checking an otherwise
possible binding, the result stays incomplete with `Unknown / LimitExceeded`.
A mismatch established before the stop can still be reported. See
[input and selection boundaries](compliance-decisions.md#input-and-selection-boundaries).
`SelectedBranch` on its own retains its legacy meaning. It accepts an exact,
case-sensitive source slice that identifies one direct alternative of the outer
OR, optionally enclosed by whole-expression parentheses. A repeated matching
slice or an attempt to select an inner alternative yields `SelectionMismatch`.
With an unconfigured profile, a single selection mode receives `ProfileUnconfigured`
and mixed modes still receive `SelectionMismatch`.

### Applying choices without a policy

Pass the original successfully parsed expression to `selectionSet.ApplySelections`.
The operation uses the same exact-text and active-route validation as policy evaluation.
A null result rejects the batch as a whole. A successful `OrSelectionApplication`
keeps the original expression and exposes its residual root. Each view node's `Original`
is the original syntax occurrence. Follow its projected `Children` to traverse surviving
operands. `OpenChoices` lists the original OR nodes still in the residual, including
nested ORs in open alternatives. To bind a new choice under an open OR, select each
enclosing OR along its route in the same batch.

`FormatResidual()` uses single spaces around operators and preserves surviving
parentheses, identifier spelling, plus, exceptions and reference components.
For example, selecting the first operand of the left OR in
`(MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)` gives
`(MIT) AND (Apache-2.0 OR OFL-1.1)`. The remaining OR still has span
`(27, 21)` in the original source. Add subsequent choices to the batch bound to
that source. For distribution decisions, evaluate the original parsed expression
with the batch so presence checks still cover discarded branches.

### Comparing a declaration with a conclusion

Give each successfully parsed field a distinct caller-local key in a
`ComplianceExpressionSource`. Keys identify occurrences independently of their
text. Set each source's document identity when it contains references. For
policy-free comparison pass an explicit `SpdxLicenseRegistry`. Policy evaluation
uses the embedded registry. The comparison exposes the registry identity and
both original parses.

```csharp
var declaration = new ComplianceExpressionSource(
    "manifest:declared", SpdxExpressionParser.Parse("MIT OR GPL-3.0-only").Expression!);
var conclusion = new ComplianceExpressionSource(
    "manifest:concluded", SpdxExpressionParser.Parse("MIT").Expression!);
var comparison = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
var audit = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
var adopted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
    trustMode: ConclusionTrustMode.AcceptUniqueSelection);
```

This comparison finds one exact route to MIT. Audit keeps the disagreement under
review and exposes the hypothetical policy result in `ReplayEvaluation`. Opt in to
`AcceptUniqueSelection` when the caller's evidence supports interpreting the
conclusion as the recorded choice. A profile presence ban still checks both
original expressions, including a branch eliminated by replay.

For an already recorded choice supply a `ConclusionSelection` with the declaration
key and an `OrSelectionSet` for its exact text. A matching residual verifies the
choice in either mode, even when some ORs remain open. `Comparison.OriginalMatch`
describes the full expressions. `Comparison.Relationship` and `Residual` describe
the supplied or inferred replay. A rejected batch and a supplied empty batch both
prevent inference. The context batch and outer-OR text shorthand also apply to the
declaration. Supply a single choice input. Reference scope for each field comes
from its own source.

See the [comparison and combined decision contract](compliance-decisions.md#comparing-and-evaluating-a-conclusion)
for precedence, scope and action behavior.

### Analyzing alternatives and replaying a route

Use the alternative analysis on a single prospective declaration. Its
`Evaluation` is the ordinary decision and action source. The projection's
`Root` contains the original findings in source order. Each node describes
its local availability and whether it is active, contingent on an open
ancestor choice, or discarded by a supplied choice. Check the finding for
the decision, source span and any remaining obligation.

`Availability` on the analysis applies to the whole declaration, including
global presence rules. A route is `Available` if recording its choices alone
would yield Allow. `RequiresEvidence` means a route also has a pending
condition such as notice verification. `Unavailable` covers an applicable
blocker or lack of a viable route.

```csharp
var analysis = ComplianceEngine.AnalyzeAlternatives("Apache-2.0 OR MIT", policy);
var witness = analysis.GetAllowedRoute();
var ranked = analysis.GetRecommendation();
var differentRanking = analysis.GetRecommendation(new ComplianceLicensePreferences(["Apache-2.0", "MIT"]));
```

`GetAllowedRoute` completes any remaining choices on the first fully
available route in source order. It retains supplied choices, including
choices passed with the outer-OR shorthand. The result includes the full
batch, a residual view in original coordinates, and its complete Allow
replay. For `(MIT OR GPL-3.0-only) AND (Apache-2.0 OR ISC)` under the example
policy the residual is `(MIT) AND (Apache-2.0)`. The ordinary evaluation still
requires two choices until a caller records them.

`GetRecommendation` considers paths through groups and open ORs that
resolve to one fully allowed, nondeprecated SPDX ID. It preserves AND,
exact WITH, plus terms and references in the route analysis. Lower rank
wins and equal-ranked occurrences use the first source occurrence. The
recommendation includes that occurrence and its entire verified batch.
A supplied in-memory ranking replaces the policy default for the query
under either schema. An empty ranking disables recommendations; the
unranked route query remains available.

Both queries verify any returned batch by replaying the original parse
under the same profile and evidence. To record a proposed choice, pass
`route.Selections` as `OrSelections` in your evaluation context for the
original declaration. Use `EvaluateConclusion` to verify historical choices.
Each alternative analysis starts from the supplied expression and context.
Analyzing a raw string from a compound assessment separately may produce a
local recommendation while the compound assessment is blocked by a source
conflict, correction failure or incomplete document coverage. Use the
effective assessment's decision, completion and actions for that occurrence.
The [decision contract](compliance-decisions.md#route-availability-and-recommendations)
describes precedence and cases where the recommendation is absent.

### Report residual review concerns

`GetReviewConcerns` is available since 0.3.0 on the result of either `AnalyzeAlternatives`
or `AnalyzeParsedAlternatives`. Existing callers can keep the same policy JSON,
decision and action handling, choice replay and category queries. For a flat report,
read `HasOpenChoices`, `Availability`, `GetRecommendation()` and `GetReviewConcerns()`
independently. The recommendation supplies a license ID only when there is a verified
single-ID recommendation. The review query uses accepted choices and locally available
routes under the original policy, profile and evidence.

| Status | How to read the result |
| --- | --- |
| `Complete` | `Groups` contains all residual group memberships, and may be empty. `Occurrences` and `Choices` retain the original admitted evidence, including covered, discarded and untagged occurrences. A decision such as `Review` or `Deny` can still have zero groups. Use the evaluation for policy decisions. |
| `Unavailable` | The declaration or context could not admit the projection. Examine `Issues` for native reasons, findings and diagnostic spans where available. |
| `Incomplete` | A native evaluation limit or a query budget stopped the projection. Read the original diagnostic through the issue's finding, or read the typed query limit, span when available and observed lower bound. |

Both non-success statuses return empty group, occurrence and choice collections and
retain the original `Alternatives`. Compare the statuses even when all three
collections are empty. Cancellation propagates as an exception.

The default group order is mixed alternatives, exception pairs and then ordinal
category IDs. Empty groups are omitted. Each group contains distinct ordinal display
terms with occurrences in ascending source order. The same display term can appear
in different groups with different source occurrences. Spans use zero-based UTF-16
code units in the original decoded declaration, including the entire WITH clause for
a pair. A term's `DisplayTerm` uses the canonical effective identity when available
and the canonical source identity otherwise. `Text` retains original spelling and spacing.

For an inspector, use the flat `Occurrences` and `Choices` collections. Each occurrence
exposes its native finding, typed source and effective identities, any alias target
and rewrite outcome, ordinal categories and exact matched rules. Each rule carries
all of its exact or left-operand roles. An explicit empty rule remains visible.
`ComplianceReviewTermIdentity` compares by value across occurrences, queries and
the source, effective and alias target forms. Equality and hashing use operand kind,
identifier, plus qualifier and exception identifier. Identifiers use ordinal
comparison, with catalogue casing already applied where known.
`EnclosingBranch` links to the nearest choice and zero-based operand index. Follow
each choice's `EnclosingBranch` to continue outward. `GoverningMixedChoice` attributes
mixed grouping. `AvailableAncestor` supplies the outermost available subtree on the
retained path for `CoveredByAvailableRoute`. `DiscardedBranch` supplies the outermost
branch excluded by an accepted selection for `DiscardedBySelection`. Each omission
pointer is null for all other dispositions. Use `Alternative` and the enclosing
branch path to inspect local availability and participation independently of omission.
A choice records its original span, bound index when present,
contributing operand indexes and direct or inherited mixing. Replay still uses
validated bindings against the original declaration.

| `ComplianceReviewOptions` member | Default and effect |
| --- | --- |
| `GroupMixedAlternatives` | `true`. When false, mixed occurrences can fall through to exception or category grouping. Choice evidence still records mixing. |
| `GroupExceptionPairs` | `true`. When false, classified pairs outside an emitted mixed group fall through to their categories. Set both switches to false for category-only groups. |
| `IgnoredComparisonCategories` | Empty. Distinct ordinal IDs are excluded only from OR comparisons. Tags and rule evidence remain intact. |
| `MaxGroupMemberships` | 65,536 distinct emitted links between groups and occurrences per query. One occurrence can consume several links in category groups. |
| `MaxCategoryWork` | 1,048,576 units per query for category tag visits during rule collection and branch set operations. This is a separate, implementation-dependent work ceiling. |

Both limits are positive and inclusive. Exceeding either returns `Incomplete` with
`GroupMembershipLimit` or `CategoryWorkLimit`. Retry with an appropriate higher
budget on the same analysis if needed. Comparison IDs must be nonempty, unpadded and unique.
Read the [decision rules](compliance-decisions.md#residual-review-semantics) for the fold,
local pruning and exception conflicts.

Run the [flat console example](../Spdx.Compliance.Examples/ReviewExample.cs) to print the
groups and original start-plus-length spans without traversing syntax. The example
prints each group's kind and adds a JSON-quoted ID for category groups. This keeps
category IDs such as `Exception` and `MixedAlternatives` distinct from the group kinds
with the same names. JSON escaping keeps IDs with quotes, backslashes or line breaks
on one line.

```powershell
dotnet run --project Spdx.Compliance.Examples -c Release -- --review
```

```text
Open choices = True, route = Unavailable, preferred ID = none
Review = Complete, groups = 2
  MixedAlternatives
    GPL-3.0-only: 18+12
    LGPL-2.1-only: 34+13
  Category "strong"
    GPL-3.0-only: 0+12
Available choice: Available, preferred ID = MIT
Review = Complete, groups = 0
Review = Complete, groups = 1
  Exception
    GPL-2.0-with-classpath-exception WITH LLVM-exception: 0+52
  Conflict/AliasExceptionConflict: target = GPL-2.0-only WITH Classpath-exception-2.0
Group heading collisions
Review = Complete, groups = 5
  MixedAlternatives
    GPL-3.0-only: 1+12
    LGPL-2.1-only: 17+13
  Exception
    GPL-2.0-only WITH Classpath-exception-2.0: 36+32
  Category "Exception"
    MPL-2.0: 73+7
  Category "MixedAlternatives"
    MPL-2.0: 73+7
  Category "quoted \u0022id\u0022\\path\nnext"
    MPL-2.0: 73+7
Review = Unavailable, groups = 0
  Evaluation/InvalidSyntax: SPDX_PARSE_UNBALANCED_PARENTHESIS at 7+1
Review = Incomplete, groups = 0
  GroupMembershipLimit: limit 2, needed at least 3
```

### Inspecting actions and branch conditions

Call `evaluation.GetActionSummary()` for a license field or
`component.Evaluation.GetActionSummary()` for a CycloneDX occurrence. This explicit
operation projects the existing finding tree into two immutable lists without
acquiring evidence or changing evaluation serialization:

- `CurrentActions` contains steps on the active route. `RecordChoice` identifies an
  open OR and provides its eligible `Alternatives` with their full child indices.
  `VerifyNotice` carries the delivery, path and digest in `Finding.Notice`.
  `ConfirmCorrection` carries the legacy pending ID in `Finding.PendingCorrectionId`.
- `BranchConditions` pairs a step with `RequiredChoices`, an outer-to-inner chain of
  missing `OrSelection` span/index pairs. Apply those choices alongside already
  recorded choices for that same declaration. Independent ORs have separate
  occurrences. The summary keeps source order and skips Cartesian combinations.

For `OFL-1.1 OR MIT`, an open evaluation has a current `RecordChoice` and a
contingent `VerifyNotice` under index zero. Selecting OFL makes the NOTICE current.
With matching delivery evidence, no action remains. Selecting MIT also yields an
empty summary, while `evaluation.Finding.Children[0].Notice` exposes OFL's inactive
evidence. A CycloneDX caller supplies choices by occurrence and reads actions beside
the occurrence's JSON Pointer.

An AND can retain a mandatory action alongside a denied or review-only sibling.
Other decisions and their evidence stay on the evaluation. Incomplete evaluations,
rejected batches, presence bans and unresolved source conflicts suppress
action guidance. A failed correction suppresses effective advice in detailed
reports, ordinary schema 2 reports and CycloneDX aggregates, including when a
denial takes precedence. A correction mismatch wrapper retains its earlier
findings as evidence. `AreActionsSuppressed` identifies blocked projections.
When projection is eligible, `ActionFinding`, `ActionSourceText` and
`ActionSourceKey` identify the tree and coordinates used for advice.
Inspect `Finding.Decision` and `IsComplete` for the disposition, including
`Review`, `Deny`, `Invalid` and `Unknown`.

An evaluation reconstructed with the public constructor and the original
finding, policy identity, profile, text and completeness retains the same
projection. A record copy that replaces the finding uses the replacement's
evidence. Changing the text, policy identity or requested profile without
re-evaluating suppresses actions and clears the source key for the mismatched
inputs. Existing finding spans still belong to their original string.
`EffectiveProfile` is available for the finding's original policy identity
and requested profile. Public constructors and record copies do not validate
manually assembled or altered evidence. Obtain new decisions, spans and
provenance by running the appropriate evaluator on the new inputs. The
projection travels with the original in-memory finding. Export the source and
action properties explicitly when a JSON consumer needs them.

## Correction catalogs

The catalog stream contains an array of entries identified by unique `id` and
`artifactKind`. A `nuget` entry has one `packageId` and `versionRange` or an array
of those pairs under `packageSelectors`. Its `license` has exactly one `id` or
`name`, and an absolute `url`. Extra catalog metadata can accompany these fields.
The loader verifies the pin before parsing catalog rules. NuGet version comparisons
honor prerelease precedence and open or exclusive endpoints. Exact pins win over
ranges, and catalog order breaks remaining ties. Floating selectors are outside this
schema. Entries for other artifact kinds cannot verify a NuGet claim.

The presence of either configured marker triggers a check. Verification requires exactly
one ID and one expected source, a matching versioned NuGet PURL, the winning selector,
and one concluded license with the exact expected ID or name and URL. Combined
evaluation uses `Review / CorrectionMismatch` when a denial, invalid outcome or
resource limit has no precedence. Without a catalog, marked occurrences carry `Unverified` correction
evidence and follow ordinary evaluation or an explicit pending route. Unmarked
occurrences follow ordinary evaluation.

`Verified` establishes that the claim matches the pinned evidence. A component with a
verified correction can still require review when the corrected license has no
distribution rule.

### Trusted artifact identity

Schema 2 supports a `subject` selector on catalog entries for artifact kinds other
than `nuget`. Its keys and string values describe the caller's full exact identity
tuple for that kind. The following catalog entry also requires a version.

```json
{
  "id": "editor-core-license",
  "artifactKind": "host-assembly",
  "subject": {
    "publisher": "Acme",
    "provider": "Acme.Tools",
    "evidence": "Editor.Core"
  },
  "versionRange": "[1.2.0,2.0.0)",
  "license": { "id": "MIT", "url": "https://spdx.org/licenses/MIT.html" }
}
```

The entire tuple matches ordinally, including its set of keys. Omit
`versionRange` for identity-only matching. A rule with a range compares the
independently supplied version using NuGet range semantics, including prerelease
precedence and endpoint inclusivity. Floating and empty ranges are rejected.
Overlapping rules produce ambiguity, and a missing or invalid version can leave
an otherwise matching rule unresolved. Only a uniquely applicable rule can
verify an assertion. The asserted rule ID, source label and concluded ID or name
and URL must match exactly.

Call `policy.VerifyCorrection` with a `CorrectionAssertion` and an independently
established `TrustedCorrectionSubject` for the same occurrence. A schema 2
catalog containing only non-NuGet rules can be pinned without JSON claim marker
names. Schema 1 catalogs and catalogs with legacy NuGet selectors still require
marker configuration. `pendingCorrections` requires `correctionProperties`.
With `AnalyzeDetailed`, supply `CorrectionArtifactKind` and any `CorrectionSubject`
through `optionsForComponent`. The declared kind selects its marker names from
`correctionPropertiesByKind`, falling back to `correctionProperties`. Omitting
the kind uses the existing NuGet path, where unconfigured marker names mean
automatic claim extraction is unavailable. An explicit kind with no applicable
marker configuration records `UnsupportedArtifactKind` and follows the
correction mismatch rules. A marked claim with a declared kind and
missing trusted subject returns `MissingTrustedIdentity` for a supported
selector. An opaque catalog entry without a `subject` selector cannot verify
through this operation. Kinds without a supported selector contract return
`UnsupportedArtifactKind` when the claim's ID and source pass provenance checks.

`CatalogSha256` confirms the acquired bytes against the policy pin.
`SourceMatchesCatalog` compares the asserted source label, `Applicability` and
`ApplicableRuleId` describe the selector check, and `Status` reports the
combined claim verification. Archive extraction, publisher authentication,
provider identity and the mapping of an assembly version to the range contract
belong to the caller. Supply trusted subject facts from that evidence.

## Aggregate evaluated occurrences

Use `ComplianceAggregator.Aggregate` to combine evaluations with unique ordinal
source keys. Use `ToOccurrence` to mix ordinary evaluations with standalone conclusions and
[license evidence sets](compliance-evidence.md) for other samples:

```csharp
var summary = ComplianceAggregator.Aggregate([
    new ComplianceEvaluationOccurrence("single-field", evaluation),
    conclusionEvaluation.ToOccurrence("compared-pair"),
    evidenceEvaluation.ToOccurrence("evidence-set")
]);
```

The conclusion and evidence set occurrences use `EffectiveEvaluation` for
their outcomes and action coordinates. `EvidenceEvaluation` retains the full
evidence set, including individual assessments, causes and coverage.
`Conclusion` retains the complete pair from a standalone conclusion or the
designated pair within an evidence set, when available. The aggregate key
identifies the sample and the individual source keys locate its findings.
An occurrence copy retains its linked `Component`, `Evidence`, `Conclusion`
and `EvidenceEvaluation` when its source key matches ordinally and its effective
evaluation is value-equal with the same `Finding` instance. Reconstructing the
evaluation around that original finding is compatible. Changing the key,
evaluation values or finding instance detaches all four links on the copy.
Restoring the original values on a later copy leaves the links detached.
Occurrence equality and hashing include the attached evidence and the identity
of its finding. A detached occurrence compares like an ordinary occurrence
constructed from the same key and evaluation.

For a CycloneDX report, the adapter uses each component's JSON Pointer
and exposes its structural role. A filter may select both roles and specific
occurrences. This example includes product files or libraries below the root,
except for a specific excluded occurrence.

```csharp
var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report, occurrence =>
    (occurrence.Role is ComponentRole.Component or ComponentRole.Nested) &&
    (occurrence.Type is "file" or "library") &&
    occurrence.Pointer != "/components/2");
```

Both CycloneDX aggregators check the entire report before invoking `include`,
so even an excluded row must pass the checks. The ordinary aggregator accepts
caller-constructed reports with initialized collections, unique nonblank
occurrence pointers, recognized roles, matching policy identities and counts,
and consistent coverage and diagnostics. The detailed aggregator also requires
the report and its evidence rows from the same detailed analysis, in their
original order. Copies can retain their links when their inputs remain
compatible. Replacing rows, reordering them, removing findings, or editing
linked evidence or report coverage invalidates a detailed copy. Restoring those
values later leaves the copy detached. The analysis identity also participates
in record equality for linked detailed results, so independent nonempty
analyses have distinct identities even for the same document. An inconsistent
report raises `ArgumentException`.

Call `report.HasMatchingEvidence(cancellationToken)` on a
`CycloneDxDetailedReport` to check the in-memory associations and coordinates
without re-evaluating the document. An incomplete analysis can still have
matching evidence. Detailed `IsComplete` requires matching evidence and
completed report and occurrence coverage. Pass a filter to select a subset
without changing the original report.

`Included` and `Excluded` reconcile to the available occurrences. Equal PURLs
are counted at each occurrence. Set `sourceIsComplete` to false if a general
input sequence represents a partially enumerated source. For CycloneDX,
document projection issues leave `TotalOccurrenceCount` unknown. An evaluation
or evidence budget can make `IsComplete` false while the total remains known.
Excluding an occurrence leaves its incomplete work, document issues and
evidence limit diagnostics visible.

Within each exact policy and requested/effective profile group, outcome buckets
combine decision, reason, completeness and role. Action buckets combine kind
and reason and distinguish current actions from those contingent on open
choices. Every action retains its occurrence, original finding and applicable
branch conditions. A shared notice counts once per occurrence and retains all
paths in its `NoticeSources`. The detailed adapter also retains the original
field pointer for actions. Coverage, decisions and action counts are independent.

## Export results and persist a choice

Use `System.Text.Json` to export results for inspection and reporting. To
reproduce an assessment, keep the original inputs and run the evaluator again.
Keep the exact policy and catalogue identities, the input or its reproducible
source, profile, reference scope and definitions, delivery and correction
evidence, options, limits, and any recorded selection that affected the assessment.
The exported decision and any hypothetical replay are reporting data.

The following runtime types implement `IJsonOnDeserialized` and throw
`NotSupportedException` when `System.Text.Json` deserializes them. This also
prevents round-tripping result graphs containing these types.

- `ComplianceFinding`, `ComplianceEvaluation` and `ComplianceActionSummary`
- `ComplianceEvaluationOccurrence` and `ComplianceAggregate`
- `CycloneDxReport`, `CycloneDxDetailedReport` and `CycloneDxAggregate`

Public result constructors, positional record members and deconstruction
remain available. The existing JSON member names are retained. The four raw
CycloneDX properties `ComponentCompliance.Declaration`,
`ComponentCompliance.ObservedLicenses`, `CycloneDxLicenseSource.RawValue` and
`CycloneDxLicenseSource.RawEntry` use `JsonIgnoreCondition.WhenWritingDefault`
to omit `Undefined` values during serialization.
An explicit JSON `null` still writes a null property. This omission is scoped to
those properties. Use explicit DTO fields for zero-based positions and indexes
so zero remains distinguishable from a missing value.

The typed CycloneDX additions use `JsonIgnore` to preserve the existing
reporting projection. Export `CycloneDxIssue.Limit` and `ObservedLowerBound`,
`EvidenceLimits` from the report or aggregate, and `Coverage.Limits` explicitly
when needed. Also project the evaluation's `RegistryIdentity`, source and action
coordinates, action suppression state, and native diagnostic `Limit` for a
report that needs those values. Use `GetActionSummary()` for the current and
contingent actions.

Run the [persistence example](../Spdx.Compliance.Examples/PersistenceExample.cs)
from the repository root with the .NET 10 SDK.

```powershell
dotnet run --project Spdx.Compliance.Examples -c Release -- --persistence
```

The example defines its own versioned JSON formats for a selection request and
an audit report. Save the occurrence's exact source key, its entire decoded
source text and every OR span's `start`, `length` and zero-based
`operandIndex`. Preserve the distinction between an explicit empty batch and
the absence of a request. Validate the format and version, enforce byte, depth
and entry ceilings, and reject missing, duplicate, unknown or invalid fields.
Keep zeros explicit. Import constructs a new `OrSelectionSet` and
`ConclusionSelection`. The current scan supplies the actual declaration and
policy independently. The evaluator determines whether the saved request still
binds and whether it can be accepted under that evidence.

The example exports an open evaluation, a verified replay of index zero,
a rejected request after the source changes, and an incomplete replay check
under a smaller input budget. The report includes provenance, coverage, the
comparison relationship, effective action coordinates and diagnostic details.

## Run the example

From the repository root with the SDK selected by `global.json`:

```powershell
dotnet run --project Spdx.Compliance.Examples -c Release
```

The [example source](../Spdx.Compliance.Examples/Program.cs) loads a synthetic policy and
catalog, evaluates a legacy outer OR choice, applies and evaluates a batch of
independent and nested choices on one parsed expression, compares the source-order
route with a ranked recommendation and a runtime override, audits and adopts a
conclusion under two profiles, evaluates an exact WITH pair and an unresolved
reference, and analyzes a component with a verified correction. It also checks
recorded CycloneDX conclusions under default and strict profiles and replays
the binding at its source pointer. It follows a NOTICE condition from an open
choice to a verified delivery and shows inactive evidence. It compares two profiles
and verifies a delivery containing two required files, one shared by two terms.
It also projects separate actions for two CycloneDX occurrences with the same declaration.

```text
OR without a choice = Conditional
OR with MIT selected = Allow
Residual expression = (MIT) AND ((MIT))
Independent and nested OR choices = Allow
Exact WITH pair = Allow
Unresolved reference = ReferenceUnresolved
Correction = Verified, distribution = Review
Conclusion audit = SourceConflict, replay = Allow
Conclusion accepted = Allow, strict = ProhibitedPresence
SBOM conclusion = Allow
SBOM strict presence = GPL-3.0-only at /components/0/evidence/licenses/0/expression
SBOM ambiguous conclusion = AmbiguousSelection
Source-order route = Apache-2.0, replay = Allow
Ranked route = MIT, runtime ranking = Apache-2.0
Historical term = GPL-2.0-with-classpath-exception, effective = GPL-2.0-only WITH Classpath-exception-2.0
Structural categories = notice, strong-copyleft, required = notice
Allowed-route categories = notice
Open NOTICE route = RecordChoice, contingent VerifyNotice
OFL selected = VerifyNotice
NOTICE verified = Allow, 0 current actions
MIT selected = 0 current actions, inactive NoticeUnverified
Delivery profiles = default/Allow, distribution/Conditional, distribution/Allow
Delivery actions = 2, shared file sources = 2
SBOM actions by pointer = VerifyNotice, RecordChoice
```

### Run the evidence set example

From the repository root, run the [evidence set scenario](../Spdx.Compliance.Examples/EvidenceSetExample.cs).

```powershell
dotnet run --project Spdx.Compliance.Examples -c Release -- --evidence
```

The package example checks a recorded conclusion against the original nuspec
declaration and compares it with a separate license-file observation. The font
example evaluates one face from a parsed name record with companion XML, an
unavailable document and an observation belonging to a different face.
The confirmed presence ban remains decisive with incomplete evidence, and the
aggregate retains the full result for each sample.

```text
Package: Allow / InferredSelection
Font face: Deny / ProhibitedPresence
Aggregate: 2 occurrences, complete = False
```

See the [license evidence guide](compliance-evidence.md) for input roles,
source attribution, typed coverage and decision precedence.

### Inspect machine-readable evidence

Run the [JSON example](../Spdx.Compliance.Examples/EvidenceExample.cs) from the repository root.

```powershell
dotnet build Spdx.Compliance.Examples -c Release
dotnet run --project Spdx.Compliance.Examples -c Release --no-build --no-restore -- --json > evidence.json
$evidence = Get-Content evidence.json -Raw | ConvertFrom-Json
if ($evidence.Verified.Reason -cne 'ChoiceAllowed' -or
    $evidence.Strict.Reason -cne 'ProhibitedPresence' -or
    $evidence.Ambiguous.Relationship -cne 'AmbiguousSelection' -or
    $evidence.MandatoryDenial.Decision -cne 'Deny' -or
    $evidence.Incomplete.IsComplete -ne $false -or
    $evidence.Aggregate.IsComplete -ne $false -or
    $evidence.StandaloneRecommendation.CombinedAdviceSuppressed -ne $true -or
    $evidence.EffectivePair.Action -cne 'VerifyNotice' -or
    $evidence.Correction.Status -cne 'Verified') {
    throw 'Unexpected evidence results.'
}
```

| JSON member | Expected finding and evidence |
| --- | --- |
| `Registry` | SPDX License List `3.29.0` and the two embedded file digests from an ordinary evaluation. |
| `Verified` | `Allow / ChoiceAllowed` with `InferredSelection`. |
| `Strict` | `Deny / ProhibitedPresence` for `GPL-3.0-only` at `/components/0/evidence/licenses/0/expression`. |
| `Ambiguous` | `Review / SourceConflict` with `AmbiguousSelection` for `MIT OR MIT`. |
| `Supplied` | `Allow / ChoiceAllowed` after supplying the second original OR operand in audit mode. |
| `MandatoryDenial` | `Deny / AndDenied` at `/components/2/evidence/licenses/0/expression` with a secondary conflict. |
| `Incomplete` | `Unknown / LimitExceeded` with no comparison or action pointer. |
| `Aggregate` | One included occurrence and unknown total with incomplete document traversal. |
| `StandaloneRecommendation` | Prospective analysis of `MIT OR MIT` can suggest the first occurrence. The ambiguous historical assessment still suppresses advice. |
| `EffectivePair` | An audit leaves `SourceConflict`. Adopting the unique OFL choice leaves `NoticeUnverified`, and the aggregate reports one `VerifyNotice` at the original declaration's span. |
| `Correction` | A marker-free catalog verifies the supplied trusted tuple and version. Omitting that input yields `MissingTrustedIdentity`. |

The isolated PackageReference consumer checks all three example modes and the resolved
dependency versions. Release verification uses NuGet.org by default. See
[Packaging and releases](release.md) for a local feed and distribution references.
