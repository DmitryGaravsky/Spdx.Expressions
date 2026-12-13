# Spdx.Compliance

[![Spdx.Compliance on NuGet](https://img.shields.io/nuget/v/Spdx.Compliance?label=NuGet)](https://www.nuget.org/packages/Spdx.Compliance/)

Spdx.Compliance is an offline .NET 10 library for evaluating SPDX license fields,
attributed license evidence and CycloneDX 1.6 component occurrences against a
caller-supplied distribution policy.

```shell
dotnet add package Spdx.Compliance --version 0.6.0
```

This example checks a package's license field alongside an independently recorded
observation. Save it as `Program.cs` in a .NET 10 console project with the package
installed.

<!-- example: attributed-evidence -->
```csharp
using System;
using System.IO;
using Spdx.Compliance;

using var policyStream = new MemoryStream(
    """{"schemaVersion":2,"id":"example","allow":["MIT"]}"""u8.ToArray());
var policy = CompliancePolicy.Load(policyStream);
var declared = LicenseEvidence.FromExpression("package-license", "MIT") with {
    Role = LicenseEvidenceRole.Declared,
    Location = "/package/metadata/license"
};
var observed = LicenseEvidence.FromIdentifier("notice-license", "MIT") with {
    Role = LicenseEvidenceRole.Observed,
    Applicability = LicenseEvidenceApplicability.Applicable,
    Location = "NOTICE"
};
var assessment = ComplianceEngine.EvaluateEvidence(declared, policy, [observed]);
Console.WriteLine(assessment.EffectiveEvaluation.Finding.Decision);
Console.WriteLine(assessment.Coverage.IsComplete);
```

Expected output

```text
Allow
True
```

## Choosing an operation

- Load a schema 1 or 2 JSON policy with `CompliancePolicy.Load`. Schema 2 supports
  optional SPDX term aliases, category rules, license preferences, profile overrides,
  global prohibitions, multiple notices and CycloneDX conclusion verification. An optional
  correction catalog must match the SHA-256 recorded in that policy.
- Call `ComplianceEngine.Evaluate` for one field, with optional SPDX document scope,
  recorded choices for independent and nested ORs, and delivery evidence. Read
  `RegistryIdentity` on the evaluation to record its embedded SPDX catalogue.
- Call `ComplianceEngine.EvaluateParsed` to reuse a successfully parsed expression under
  the policy's expression limits, or `OrSelectionSet.ApplySelections` to inspect and
  format the residual expression from a batch of choices without loading a policy.
- Call `ComplianceEngine.CompareConclusion` for structural comparison of two original
  expressions, or `ComplianceEngine.EvaluateConclusion` to audit the relationship and
  inspect the hypothetical replay. Opt in to accepting a unique inferred choice.
- Call `ComplianceEngine.EvaluateEvidence` for a primary declaration, an optional
  designated conclusion and additional source-attributed occurrences. The result
  retains independent source evaluations, structural matches, typed causes and
  coverage. Additional evidence can block or qualify the effective decision.
- Call `ComplianceEngine.AnalyzeAlternatives` or `AnalyzeParsedAlternatives` to inspect
  available routes and request a verified choice batch. Single-ID recommendations
  use the policy ranking or an in-memory override and apply to one prospective
  declaration. A combined assessment can still block advice for that occurrence.
- Call `GetCategoryAnalysis()` on an alternative analysis to inspect all term occurrences
  and summarize possible and required categories across structural or fully allowed routes.
- Call `GetReviewConcerns()` on the same analysis to report remaining classified terms
  by category, exception pair or mixed alternative. Groups include original UTF-16 spans
  and retain native findings and alias evidence. Check completion status before
  using the groups. A complete result with zero groups can accompany a denial.
- Call `CycloneDxComplianceAnalyzer.Analyze` for a CycloneDX 1.6 JSON stream. Inspect each
  occurrence's decision, declared and observed licenses, and independent correction finding.
- Call `CycloneDxComplianceAnalyzer.AnalyzeDetailed` for per-field JSON Pointers, source-bound
  replay and scan coverage. Choose how to interpret recorded conclusions independently
  of extending presence checks beyond the eligible pair. A mandatory denial in
  the compared declaration takes precedence over disagreement. Both causes remain visible.
  Read `SourceKey` on either report's evaluation for the JSON Pointer of its decoded source text.
- Call `CompliancePolicy.VerifyCorrection` to check a correction against the pinned
  catalog and trusted occurrence identity supplied by your application. Schema 2
  supports exact identity tuples with optional version ranges and marker-free
  catalogs for direct checks of non-NuGet rules.
- Call `GetActionSummary()` on a policy evaluation to see current choices and evidence checks,
  plus branch conditions for eligible routes. Shared notice actions retain each originating
  occurrence and its applicable choices.
- Call `ComplianceAggregator` to select and group evaluations or CycloneDX occurrences
  by policy and outcome. Use `ConclusionEvaluation.ToOccurrence` to include a
  conclusion's effective result and full comparison evidence or
  `LicenseEvidenceEvaluation.ToOccurrence` to retain a multi-source evaluation. The
  summary retains current and contingent actions, occurrence provenance, exclusions
  and coverage.

A verified correction confirms the assertion matches the pinned rule. Distribution depends on the
applicable policy rules and evidence. A complete document report describes the evaluated
occurrences and does not issue a release approval.

## Reading name rules in 0.6.0

Call `policy.GetNamedLicenseRules()` to list the validated groups in policy order.
Each group keeps its exact `Names`. For a target written as `mit`, `DeclaredLicense`
is `mit` and `License` is `MIT`. Both are null for an owner rule or an unmapped
group. Check `Owner` separately. Applications can use this view to detect collisions
before building a case-insensitive lookup. CycloneDX evaluation still matches names
exactly and applies the policy to the mapped term.

## Upgrading from 0.4.0

- Both CycloneDX entry points share four evidence budgets across the document.
  Check `IsComplete` and inspect `EvidenceLimits` even when `Issues` is empty.
  A limit can prevent verification of a recorded choice. A confirmed mismatch
  still rejects the choice.
- Keep each detailed report with its original rows. `HasMatchingEvidence()` checks
  their association independently of completion. Aggregation rejects inconsistent
  reports before filtering. Changing an occurrence's source or replacing its
  evaluation with a different finding detaches the copy's evidence.
- System.Text.Json omits absent raw CycloneDX fields and preserves explicit nulls.
  Reading composite results back into engine types is unsupported and can now
  throw `NotSupportedException`. Store the original inputs and explicit selections
  to run the evaluation again. Export diagnostic details and source keys explicitly.

The application supplies all policy data and evidence. Evaluation performs no network
or filesystem access.

See the [policy schema, migration guide and runnable examples](https://github.com/DmitryGaravsky/Spdx.Expressions/blob/compliance-v0.6.0/docs/compliance.md)
and the [license evidence guide](https://github.com/DmitryGaravsky/Spdx.Expressions/blob/compliance-v0.6.0/docs/compliance-evidence.md).
Check package availability on [NuGet](https://www.nuget.org/packages/Spdx.Compliance/0.6.0)
and find distributed assets and checksums in the [tagged release](https://github.com/DmitryGaravsky/Spdx.Expressions/releases/tag/compliance-v0.6.0).
