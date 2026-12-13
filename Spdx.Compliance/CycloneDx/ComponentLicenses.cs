using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    static partial class ComponentLicenses {
        static CorrectionFinding? ReadCorrection(JsonElement component, CompliancePolicy policy, CancellationToken token,
            out CorrectionClaim claim, CycloneDxOccurrenceOptions? options, EvidenceBudget budget, string? licenseText) {
            budget.TakeWork();
            string? kind = options?.CorrectionArtifactKind;
            var markers = kind is null ? policy.Markers : policy.MarkersByKind.GetValueOrDefault(kind) ?? policy.Markers;
            claim = markers is null ? default : CorrectionClaim.Read(component, markers, token, budget);
            if(kind is not null) {
                if(markers is null)
                    return new(null, null, CorrectionStatus.UnsupportedArtifactKind, policy.Identity.CatalogSha256) {
                        ArtifactKind = kind,
                        Applicability = CorrectionApplicability.UnsupportedArtifactKind
                    };
                if(!claim.IsMarked)
                    return null;
                var license = ReadCorrectionLicense(component.Get("licenses"), licenseText);
                var assertion = new CorrectionAssertion(kind, claim.Id, claim.Source, license);
                return policy.VerifyCorrection(assertion, options?.CorrectionSubject, token, budget);
            }
            if(!claim.IsMarked)
                return null;
            return policy.Catalog is { } catalog ? catalog.Check(component, claim, token, budget, licenseText)
                : new(claim.Id, claim.Source, CorrectionStatus.Unverified, null);
        }
        static CorrectionLicense? ReadCorrectionLicense(JsonElement entries, string? text) {
            if(entries.ValueKind != JsonValueKind.Array || entries.GetArrayLength() != 1 ||
                entries[0].Get("expression").ValueKind != JsonValueKind.Undefined)
                return null;
            var license = entries[0].Get("license");
            var id = license.Get("id");
            var name = license.Get("name");
            if(license.Text("acknowledgement") != "concluded" ||
                !(id.ValueKind == JsonValueKind.String && name.ValueKind == JsonValueKind.Undefined ||
                  name.ValueKind == JsonValueKind.String && id.ValueKind == JsonValueKind.Undefined))
                return null;
            return new(id.ValueKind == JsonValueKind.String ? text : null, name.ValueKind == JsonValueKind.String ? text : null,
                license.Text("url"));
        }
        static DecisionFact? PendingCorrection(DecisionFact primary, Term term, ComponentOccurrence occurrence,
            CompliancePolicy policy, CorrectionFinding? correction, CorrectionClaim claim) {
            if(correction is { Status: CorrectionStatus.Unverified, ArtifactKind: null } && primary.Finding.Reason == NoPolicyRule &&
                claim is { IdCount: 1, SourceCount: 1, Id: { } correctionId } && !string.IsNullOrWhiteSpace(claim.Source) &&
                occurrence.Purl is { } purl && PackageIdentity.Matches(purl, occurrence.Name, occurrence.Version) &&
                term.Text is { } text && SpdxLicenseRegistry.Default.TryGetLicense(text, out var license) &&
                policy.Rules.Pending.ContainsKey((purl, license.Identifier, correctionId))) {
                var finding = new ComplianceFinding(Conditional, CorrectionUnconfirmed) { PendingCorrectionId = correctionId };
                return new(primary.Key, finding, primary.SourceText);
            }
            return null;
        }
        static DecisionFact? CorrectionFailure(ComponentOccurrence occurrence, CorrectionFinding? correction) {
            return correction is { Failed: true }
                ? new(occurrence.Pointer, new(Review, CorrectionMismatch)) : null;
        }
        static JsonElement Clone(JsonElement value) {
            return value.ValueKind == JsonValueKind.Undefined ? default : value.Clone();
        }
        static string SlotSuffix(TermKind kind) {
            return kind switch {
                TermKind.Expression => "/expression",
                TermKind.Id => "/license/id",
                _ => "/license/name"
            };
        }
        static Term ReadDeclaration(JsonElement declaration) {
            if(declaration.ValueKind == JsonValueKind.Undefined)
                return new(FieldMissing, Unknown);
            if(declaration.ValueKind != JsonValueKind.Array)
                return new(WrongField, Invalid);
            return declaration.GetArrayLength() switch {
                0 => new(NoLicenseEntries, Unknown),
                1 => new(WrongField, Invalid),
                _ => new(MultipleEntries, Review)
            };
        }
        static bool TryReadTermSlot(JsonElement entry, out JsonElement value, out TermKind kind) {
            value = default;
            kind = default;
            var expression = entry.Get("expression");
            var license = entry.Get("license");
            if((expression.ValueKind == JsonValueKind.Undefined) == (license.ValueKind == JsonValueKind.Undefined))
                return false;
            if(expression.ValueKind == JsonValueKind.String) {
                value = expression;
                kind = TermKind.Expression;
                return true;
            }
            if(license.ValueKind != JsonValueKind.Object)
                return false;
            var name = license.Get("name");
            var id = license.Get("id");
            if(name.ValueKind == JsonValueKind.String && id.ValueKind == JsonValueKind.Undefined) {
                value = name;
                kind = TermKind.Name;
                return true;
            }
            if(id.ValueKind == JsonValueKind.String && name.ValueKind == JsonValueKind.Undefined) {
                value = id;
                kind = TermKind.Id;
                return true;
            }
            return false;
        }
        static ComplianceEvaluation EvaluateTerm(Term term, ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, CancellationToken token, SpdxLicenseFieldResult? field, bool legacyPresence, EvidenceBudget budget) {
            bool configured = ComplianceEngine.TryProfile(policy, context, out var prohibited);
            if(!configured && legacyPresence && (prohibited.IsEmpty || term.Problem is not null))
                return ComplianceEngine.Result(policy, context, term.Text, ComplianceEngine.UnconfiguredProfile(context));
            ComplianceEvaluation evaluation;
            if(term.Problem is { } reason) {
                var problem = new ComplianceFinding(term.Decision, reason);
                if(context.OrSelections is not null || (context.SelectedBranch is not null && term.Decision != Invalid))
                    problem = ComplianceEngine.RejectSelection(problem, context.SelectedBranch);
                evaluation = ComplianceEngine.Result(policy, context, null, problem);
            }
            else if(term.Kind != TermKind.Name) {
                field ??= SpdxLicenseFieldReader.Read(term.Text, policy.ParseOptions, token);
                evaluation = ComplianceEngine.EvaluateReadField(field, policy, context, PolicyPresence.Empty, term.Kind == TermKind.Id, token, budget);
            }
            else
                evaluation = EvaluateNameTerm(term.Text!, occurrence, policy, context, configured, token, legacyPresence, budget);
            if(!legacyPresence && !configured && evaluation.Finding.Decision != Invalid && evaluation.IsComplete)
                return ComplianceEngine.Result(policy, context, term.Text, ComplianceEngine.UnconfiguredProfile(context));
            return evaluation;
        }
        static ComplianceEvaluation EvaluateNameTerm(string name, ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, bool configured, CancellationToken token, bool legacyPresence, EvidenceBudget budget) {
            if(name.Length > policy.ParseOptions.MaxInputLength) {
                var limit = new ComplianceFinding(Unknown, LimitExceeded);
                return ComplianceEngine.ProjectFieldFailure(name, policy, context, limit, token, complete: false);
            }
            var finding = EvaluateName(name, occurrence, policy, context, token, budget);
            if(legacyPresence && !configured && finding.Reason != ProhibitedPresence)
                return ComplianceEngine.Result(policy, context, name, ComplianceEngine.UnconfiguredProfile(context));
            if(context.OrSelections is not null && finding.Reason == ProhibitedPresence) {
                var rejection = new ComplianceFinding(Invalid, SelectionMismatch) { Selection = context.SelectedBranch };
                finding = finding with { Children = [rejection] };
            }
            else if(context.OrSelections is not null || (context.SelectedBranch is not null && finding.Decision is not (Invalid or Deny)))
                finding = ComplianceEngine.RejectSelection(finding, context.SelectedBranch);
            return ComplianceEngine.Result(policy, context, name, finding);
        }
        static ComplianceFinding EvaluateName(string name, ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, CancellationToken token, EvidenceBudget budget) {
            budget.TakeWork();
            if(string.IsNullOrWhiteSpace(name))
                return new(Invalid, FieldEmpty);
            if(IsFileReference(name))
                return new(Review, FileOnly);
            var rule = policy.Rules.FindNamedLicenseRule(name);
            if(rule is null)
                return new(Review, NamedTerms);
            if(rule.License is { } license) {
                var term = new PolicyTerm(license);
                var rewrite = policy.Rules.Terms.Rewrite(term);
                var profile = policy.Rules.GetProfile(context.Profile);
                return profile is null ? ComplianceEngine.UnconfiguredProfile(context) :
                    ComplianceEngine.EvaluateTerm(profile, context, rewrite, token, budget) with { AliasTarget = license };
            }
            if(rule.Owner is not { } expected)
                return new(Review, OwnershipUnconfirmed);
            string? owner = PackageIdentity.Matches(occurrence.Purl, occurrence.Name, occurrence.Version)
                ? context.Ownership?.Find(occurrence.Purl) : null;
            return new(owner == expected ? Allow : Review, owner == expected ? OwnershipConfirmed : OwnershipUnconfirmed) {
                Ownership = new(occurrence.Purl, name, expected, owner)
            };
        }
        static bool IsFileReference(string name) {
            if(name.StartsWith("SEE LICENSE IN ", StringComparison.OrdinalIgnoreCase))
                return true;
            var leaf = name.AsSpan()[(name.AsSpan().LastIndexOfAny('/', '\\') + 1)..];
            // A standalone file name identifies a location in the package without asserting license terms.
            var extension = Path.GetExtension(leaf);
            if(leaf.Length > extension.Length && leaf.IndexOfAny(' ', '\t') < 0 &&
                (extension.Equals(".txt", StringComparison.OrdinalIgnoreCase) || extension.Equals(".md", StringComparison.OrdinalIgnoreCase) ||
                 extension.Equals(".rtf", StringComparison.OrdinalIgnoreCase) || extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase)))
                return true;
            var stem = Path.GetFileNameWithoutExtension(leaf);
            return stem.Equals("LICENSE", StringComparison.OrdinalIgnoreCase) || stem.Equals("LICENCE", StringComparison.OrdinalIgnoreCase) ||
                stem.Equals("COPYING", StringComparison.OrdinalIgnoreCase) || stem.Equals("NOTICE", StringComparison.OrdinalIgnoreCase);
        }
        enum TermKind { Expression, Id, Name }
        readonly record struct Term(string? Text, TermKind Kind, ComplianceReason? Problem, ComplianceDecision Decision) {
            internal Term(string text, TermKind kind) : this(text, kind, null, Unknown) {
            }
            internal Term(ComplianceReason reason, ComplianceDecision decision) : this(null, default, reason, decision) {
            }
        }
    }
}
