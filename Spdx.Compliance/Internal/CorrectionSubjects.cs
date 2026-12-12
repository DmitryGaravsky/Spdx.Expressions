using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Text.Json;
using System.Threading;
using NuGet.Versioning;

namespace Spdx.Compliance {
    sealed partial class CorrectionCatalog {
        readonly FrozenDictionary<(string Kind, string Identity), ImmutableArray<SubjectCandidate>> subjects;
        readonly FrozenSet<string> subjectKinds;
        static void AddSubjectRule(JsonElement entry, string id, string kind,
            Dictionary<(string Kind, string Identity), List<SubjectCandidate>> subjects, CancellationToken token) {
            var selector = entry.Get("subject");
            if(selector.ValueKind != JsonValueKind.Object || entry.Get("packageId").ValueKind != JsonValueKind.Undefined ||
                entry.Get("packageSelectors").ValueKind != JsonValueKind.Undefined)
                throw Invalid($"Correction '{id}' requires one subject object without NuGet selectors.");
            var identity = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach(var fact in selector.EnumerateObject()) {
                token.ThrowIfCancellationRequested();
                if(string.IsNullOrWhiteSpace(fact.Name) || fact.Value.ValueKind != JsonValueKind.String ||
                    string.IsNullOrWhiteSpace(fact.Value.GetString()))
                    throw Invalid($"Correction '{id}' requires nonempty subject keys and string values.");
                identity.Add(fact.Name, fact.Value.GetString()!);
            }
            if(identity.Count == 0)
                throw Invalid($"Correction '{id}' requires at least one subject fact.");
            VersionRange? range = null;
            if(entry.Get("versionRange").ValueKind != JsonValueKind.Undefined &&
                (entry.Text("versionRange") is not { } text || !TryReadRange(text, out range)))
                throw Invalid($"Correction '{id}' has an invalid NuGet version range for its subject.");
            string key = TrustedCorrectionSubject.GetIdentityKey(identity, token);
            if(!subjects.TryGetValue((kind, key), out var list))
                subjects.Add((kind, key), list = []);
            var rule = ReadRule(entry, id);
            list.Add(new(rule, range));
        }
        internal CorrectionFinding Check(CorrectionAssertion assertion, TrustedCorrectionSubject? subject, CancellationToken token,
            EvidenceBudget? budget) {
            var applicability = FindSubject(assertion.ArtifactKind, subject, token, budget, out var rule);
            bool sourceMatches = assertion.Source == source;
            CorrectionStatus status;
            if(string.IsNullOrWhiteSpace(assertion.Id) || !sourceMatches)
                status = CorrectionStatus.InvalidProvenance;
            else if(artifactKinds.TryGetValue(assertion.Id, out string? kind) && kind != assertion.ArtifactKind)
                status = CorrectionStatus.WrongArtifactKind;
            else {
                status = applicability switch {
                    CorrectionApplicability.UnsupportedArtifactKind => CorrectionStatus.UnsupportedArtifactKind,
                    CorrectionApplicability.MissingTrustedIdentity => CorrectionStatus.MissingTrustedIdentity,
                    CorrectionApplicability.WrongArtifactKind => CorrectionStatus.WrongArtifactKind,
                    CorrectionApplicability.InvalidTrustedVersion => CorrectionStatus.InvalidTrustedVersion,
                    CorrectionApplicability.Ambiguous => CorrectionStatus.AmbiguousSelector,
                    _ when rule?.Id != assertion.Id => CorrectionStatus.SelectorMismatch,
                    _ when assertion.License != new CorrectionLicense(rule!.LicenseId, rule.Name, rule.Url) => CorrectionStatus.LicenseMismatch,
                    _ => CorrectionStatus.Verified
                };
            }
            return new(assertion.Id, assertion.Source, status, Digest) {
                ArtifactKind = assertion.ArtifactKind,
                SourceMatchesCatalog = sourceMatches,
                Applicability = applicability,
                ApplicableRuleId = rule?.Id
            };
        }
        CorrectionApplicability FindSubject(string kind, TrustedCorrectionSubject? subject, CancellationToken token, EvidenceBudget? budget,
            out Rule? match) {
            match = null;
            if(!subjectKinds.Contains(kind))
                return CorrectionApplicability.UnsupportedArtifactKind;
            if(subject is null)
                return CorrectionApplicability.MissingTrustedIdentity;
            if(subject.ArtifactKind != kind)
                return CorrectionApplicability.WrongArtifactKind;
            if(!subjects.TryGetValue((kind, subject.IdentityKey), out var candidates))
                return CorrectionApplicability.NoMatchingRule;
            string? versionText = subject.Version;
            bool hasVersion = !string.IsNullOrWhiteSpace(versionText);
            NuGetVersion? version = null;
            if(hasVersion && versionText == versionText!.Trim())
                NuGetVersion.TryParse(versionText, out version);
            bool unresolvedRange = false;
            foreach(var candidate in candidates) {
                token.ThrowIfCancellationRequested();
                budget?.TakeWork();
                if(candidate.Range is { } range) {
                    if(version is null) {
                        unresolvedRange = true;
                        continue;
                    }
                    if(!range.Satisfies(version))
                        continue;
                }
                if(match is not null) {
                    match = null;
                    return CorrectionApplicability.Ambiguous;
                }
                match = candidate.Rule;
            }
            if(unresolvedRange) {
                match = null;
                return hasVersion ? CorrectionApplicability.InvalidTrustedVersion : CorrectionApplicability.MissingTrustedIdentity;
            }
            return match is null ? CorrectionApplicability.NoMatchingRule : CorrectionApplicability.Matched;
        }
        readonly record struct SubjectCandidate(Rule Rule, VersionRange? Range);
    }
}
