using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Text.Json;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    static partial class ComponentLicenses {
        internal static ComponentCompliance Evaluate(JsonElement component, ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, CancellationToken token) {
            var declaration = component.Get("licenses");
            var observations = component.Get("evidence").Get("licenses");
            var term = ReadDeclaration(declaration);
            var correction = ReadCorrection(component, policy, token, out var claim);
            var result = EvaluateTerm(term, occurrence, policy, context, token);
            string pointer = occurrence.Pointer + "/licenses";
            if(term.Text is not null)
                pointer += "/0" + SlotSuffix(term.Kind);
            DecisionFact? conflict = null;
            bool complete = result.IsComplete;
            if(term.Text is not null && result.IsComplete && result.Finding.Reason != ProfileUnconfigured) {
                var conflicts = Conflicts(term, observations, policy, token, out complete);
                if(!conflicts.IsEmpty)
                    conflict = new(pointer, new(Review, SourceConflict) { ConflictingObservations = conflicts });
            }
            var primary = DecisionFact.From(pointer, result);
            var resolution = DecisionResolution.ResolveLegacy(primary, conflict, complete, CorrectionFailure(occurrence, correction),
                PendingCorrection(primary, term, occurrence, policy, correction, claim),
                preserveLegacyActions: policy.Identity.SchemaVersion == 1);
            result = resolution.Project(result);
            return new(occurrence, Clone(declaration), Clone(observations), result, correction);
        }
        static CorrectionFinding? ReadCorrection(JsonElement component, CompliancePolicy policy, CancellationToken token,
            out CorrectionClaim claim, CycloneDxOccurrenceOptions? options = null) {
            string? kind = options?.CorrectionArtifactKind;
            var markers = kind is null ? policy.Markers : policy.MarkersByKind.GetValueOrDefault(kind) ?? policy.Markers;
            claim = markers is null ? default : CorrectionClaim.Read(component, markers, token);
            if(kind is not null) {
                if(markers is null)
                    return new(null, null, CorrectionStatus.UnsupportedArtifactKind, policy.Identity.CatalogSha256) {
                        ArtifactKind = kind,
                        Applicability = CorrectionApplicability.UnsupportedArtifactKind
                    };
                if(!claim.IsMarked)
                    return null;
                var license = ReadCorrectionLicense(component.Get("licenses"));
                var assertion = new CorrectionAssertion(kind, claim.Id, claim.Source, license);
                return policy.VerifyCorrection(assertion, options?.CorrectionSubject, token);
            }
            if(!claim.IsMarked)
                return null;
            return policy.Catalog is { } catalog ? catalog.Check(component, claim, token)
                : new(claim.Id, claim.Source, CorrectionStatus.Unverified, null);
        }
        static CorrectionLicense? ReadCorrectionLicense(JsonElement entries) {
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
            return new(license.Text("id"), license.Text("name"), license.Text("url"));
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
                1 => ReadTerm(declaration[0]),
                _ => new(MultipleEntries, Review)
            };
        }
        static Term ReadTerm(JsonElement entry) {
            return TryReadTermSlot(entry, out var value, out var kind) ? new(value.GetString()!, kind) : new(WrongField, Invalid);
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
            ComplianceContext context, CancellationToken token, SpdxLicenseFieldResult? field = null, bool legacyPresence = true) {
            bool configured = ComplianceEngine.TryProfile(policy, context, out var prohibited);
            if(!configured && legacyPresence && (prohibited.IsEmpty || term.Problem is not null))
                return ComplianceEngine.Result(policy, context, term.Text, ComplianceEngine.UnconfiguredProfile(context));
            if(!legacyPresence)
                prohibited = PolicyPresence.Empty;
            ComplianceEvaluation evaluation;
            if(term.Problem is { } reason) {
                var problem = new ComplianceFinding(term.Decision, reason);
                if(context.OrSelections is not null || (context.SelectedBranch is not null && term.Decision != Invalid))
                    problem = ComplianceEngine.RejectSelection(problem, context.SelectedBranch);
                evaluation = ComplianceEngine.Result(policy, context, null, problem);
            }
            else if(term.Kind != TermKind.Name) {
                field ??= SpdxLicenseFieldReader.Read(term.Text, policy.ParseOptions, token);
                evaluation = ComplianceEngine.EvaluateReadField(field, policy, context, prohibited, term.Kind == TermKind.Id, token);
            }
            else
                evaluation = EvaluateNameTerm(term.Text!, occurrence, policy, context, configured, prohibited, token, legacyPresence);
            if(!legacyPresence && !configured && evaluation.Finding.Decision != Invalid && evaluation.IsComplete)
                return ComplianceEngine.Result(policy, context, term.Text, ComplianceEngine.UnconfiguredProfile(context));
            return evaluation;
        }
        static ComplianceEvaluation EvaluateNameTerm(string name, ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, bool configured, PolicyPresence prohibited, CancellationToken token, bool legacyPresence) {
            if(name.Length > policy.ParseOptions.MaxInputLength) {
                var limit = new ComplianceFinding(Unknown, LimitExceeded);
                if(legacyPresence && context.OrSelections is not null)
                    limit = ComplianceEngine.RejectSelection(limit, context.SelectedBranch);
                return ComplianceEngine.Result(policy, context, name, limit, complete: false);
            }
            var finding = EvaluateName(name, occurrence, policy, context, prohibited, token);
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
            ComplianceContext context, PolicyPresence prohibited, CancellationToken token) {
            if(string.IsNullOrWhiteSpace(name))
                return new(Invalid, FieldEmpty);
            if(IsFileReference(name))
                return new(Review, FileOnly);
            if(!policy.Rules.Names.TryGetValue(name, out var rule))
                return new(Review, NamedTerms);
            if(rule.License is { } license) {
                var term = new PolicyTerm(license);
                var rewrite = policy.Rules.Terms.Rewrite(term);
                if(!prohibited.IsEmpty) {
                    foreach(var (key, _) in rewrite.PresenceTerms()) {
                        if(prohibited.Contains(key))
                            return ExpressionEvaluation.PresenceFinding(rewrite, key, prohibited.Global.Contains(key))
                                with { AliasTarget = license };
                    }
                }
                var profile = policy.Rules.GetProfile(context.Profile);
                return profile is null ? ComplianceEngine.UnconfiguredProfile(context) :
                    ComplianceEngine.EvaluateTerm(policy, profile, context, term, token) with { AliasTarget = license };
            }
            if(rule.Owner is not { } expected)
                return new(Review, OwnershipUnconfirmed);
            string? owner = PackageIdentity.Matches(occurrence.Purl, occurrence.Name, occurrence.Version)
                ? context.Ownership?.Find(occurrence.Purl) : null;
            return new(owner == expected ? Allow : Review, owner == expected ? OwnershipConfirmed : OwnershipUnconfirmed) {
                Ownership = new(occurrence.Purl, name, expected, owner)
            };
        }
        static ImmutableArray<string> Conflicts(Term term, JsonElement observations, CompliancePolicy policy,
            CancellationToken token, out bool complete) {
            complete = true;
            if(observations.ValueKind != JsonValueKind.Array)
                return [];
            var conflicts = ImmutableArray.CreateBuilder<string>();
            string? canonical = null;
            bool originalCompared = false;
            policy.Rules.Names.TryGetValue(term.Text!, out var originalRule);
            string? expression = term.Kind != TermKind.Name ? term.Text : originalRule?.License;
            foreach(var entry in observations.EnumerateArray()) {
                token.ThrowIfCancellationRequested();
                var other = ReadTerm(entry);
                if(other.Text is not { } text || (other.Kind == TermKind.Name && IsFileReference(text)))
                    continue;
                if(text == term.Text && (other.Kind == term.Kind || (other.Kind != TermKind.Name && term.Kind != TermKind.Name)))
                    continue;
                if(other.Kind == TermKind.Name && term.Kind == TermKind.Name && originalRule is not null &&
                    policy.Rules.Names.TryGetValue(text, out var observedRule) && ReferenceEquals(originalRule, observedRule))
                    continue;
                if(other.Kind != TermKind.Name && expression is not null) {
                    var read = SpdxLicenseFieldReader.Read(text, policy.ParseOptions, token);
                    complete &= read.Kind != SpdxLicenseFieldKind.LimitExceeded;
                    if(!originalCompared) {
                        var original = SpdxLicenseFieldReader.Read(expression, policy.ParseOptions, token).Expression;
                        if(original is not null)
                            canonical = SpdxExpressionFormatter.FormatCanonicalCasing(original, SpdxLicenseRegistry.Default, token);
                        originalCompared = true;
                    }
                    if(canonical is not null && read.Expression is { } observed &&
                        canonical == SpdxExpressionFormatter.FormatCanonicalCasing(observed, SpdxLicenseRegistry.Default, token))
                        continue;
                }
                // Keep observations in the raw JSON even when one occurrence already proves a conflict.
                if(conflicts.Count == 0)
                    conflicts.Add(text);
            }
            return conflicts.ToImmutable();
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
