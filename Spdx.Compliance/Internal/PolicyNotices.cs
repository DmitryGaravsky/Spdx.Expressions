using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    sealed record NoticeInput(string?[]? Terms, string? File, string? Sha256);
    readonly record struct NoticeRequirement(PolicyTerm ConfiguredTerm, string File, string Sha256);
    sealed class PolicyNotices(FrozenDictionary<PolicyTerm, ImmutableArray<NoticeRequirement>> byTerm) {
        static readonly PolicyNotices Empty = new(FrozenDictionary<PolicyTerm, ImmutableArray<NoticeRequirement>>.Empty);
        internal static PolicyNotices Read(NoticeInput?[]? entries, PolicyTerms terms, ComplianceLimits limits,
            string field, CancellationToken token) {
            if(entries is not { Length: > 0 })
                return Empty;
            var grouped = new Dictionary<PolicyTerm, List<NoticeRequirement>>();
            var digests = new Dictionary<string, string>(StringComparer.Ordinal);
            var unique = new HashSet<(PolicyTerm Term, string File)>();
            foreach(var entry in entries) {
                token.ThrowIfCancellationRequested();
                if(entry?.Terms is not { Length: > 0 } covered || !Input.IsRelativeFile(entry.File) || !Input.IsDigest(entry.Sha256))
                    throw CompliancePolicy.Invalid($"{field} requires exact terms, a slash-separated relative file and a SHA-256 digest.");
                string file = entry.File!;
                string digest = entry.Sha256!.ToLowerInvariant();
                if(!digests.TryAdd(file, digest) && digests[file] != digest)
                    throw CompliancePolicy.Invalid($"Conflicting digests for '{file}' in {field}.");
                foreach(string? item in covered) {
                    var configured = PolicyTerm.Read(item, field + ".terms", token);
                    var rewrite = terms.Rewrite(configured);
                    if(rewrite.Effective is not { } exact || RequiresDeprecationReview(exact))
                        throw CompliancePolicy.Invalid($"{field} has an unusable effective term for '{configured.Text}'.");
                    if(!unique.Add((exact, file)))
                        throw CompliancePolicy.Invalid($"Duplicate notice requirement for '{exact.Text}' at '{file}' in {field}.");
                    if(!grouped.TryGetValue(exact, out var matches)) {
                        matches = new();
                        grouped.Add(exact, matches);
                    }
                    if(matches.Count == limits.MaxNoticeRequirementsPerTerm) {
                        const string message = "A term exceeds the configured notice requirement limit.";
                        throw new CompliancePolicyException(CompliancePolicyError.InputLimit, message);
                    }
                    matches.Add(new(configured, file, digest));
                }
            }
            var snapshots = new Dictionary<PolicyTerm, ImmutableArray<NoticeRequirement>>();
            foreach(var (term, requirements) in grouped) {
                token.ThrowIfCancellationRequested();
                snapshots.Add(term, [.. requirements]);
            }
            return new(snapshots.ToFrozenDictionary());
        }
        static bool RequiresDeprecationReview(PolicyTerm term) {
            if(term.Exception is null && term.License.EndsWith('+'))
                return false;
            SpdxLicenseRegistry.Default.TryGetLicense(term.BaseId, out var license);
            return license!.IsDeprecated || (term.Exception is { } exception &&
                SpdxLicenseRegistry.Default.TryGetException(exception, out var entry) && entry.IsDeprecated);
        }
        internal void Validate(PolicyProfile profile, string field, PolicyChecks checks) {
            foreach(var (term, requirements) in byTerm) {
                checks.Visit();
                bool listed = profile.TryDecision(term, out var decision);
                if(listed && decision == Deny)
                    throw CompliancePolicy.Invalid($"{field} requires notice files for denied term '{term.Text}'.");
                if(!listed && (term.Exception is not null || term.License.EndsWith('+')))
                    throw CompliancePolicy.Invalid($"{field} requires an exact allow rule for notice term '{term.Text}'.");
                foreach(var requirement in requirements) {
                    checks.Visit();
                    if(requirement.ConfiguredTerm != term &&
                        profile.TryDecision(requirement.ConfiguredTerm, out var original) && original == Deny)
                        throw CompliancePolicy.Invalid($"{field} requires notice files for denied term '{requirement.ConfiguredTerm.Text}'.");
                }
            }
        }
        internal ComplianceFinding? Evaluate(PolicyTerm term, NoticeDelivery? delivery, CancellationToken token,
            EvidenceBudget? budget, SpdxSourceSpan? span) {
            if(!byTerm.TryGetValue(term, out var requirements))
                return null;
            token.ThrowIfCancellationRequested();
            budget?.TakeWork(requirements.Length, span);
            var details = ImmutableArray.CreateBuilder<NoticeRequirementFinding>(requirements.Length);
            var strongest = NoticeVerified;
            string effective = term.ProjectText(budget, span);
            foreach(var requirement in requirements) {
                token.ThrowIfCancellationRequested();
                var (evidence, status) = Check(requirement.File, requirement.Sha256, delivery);
                string configured = requirement.ConfiguredTerm == term ? effective : requirement.ConfiguredTerm.ProjectText(budget, span);
                details.Add(new(configured, effective, evidence, status));
                if(Rank(status) > Rank(strongest))
                    strongest = status;
            }
            return new(Decision(strongest), strongest) { NoticeRequirements = details.MoveToImmutable() };
        }
        internal static (NoticeFinding Evidence, ComplianceReason Status) Check(string file, string sha256, NoticeDelivery? delivery) {
            string? observed = delivery?.Find(file);
            bool complete = delivery?.IsComplete == true;
            var status = observed switch {
                null when complete => NoticeMissing,
                null => NoticeUnverified,
                _ when observed == sha256 => NoticeVerified,
                _ => NoticeMismatch
            };
            return (new(delivery?.Id, file, sha256, observed, complete), status);
        }
        internal static ComplianceDecision Decision(ComplianceReason status) {
            return status switch {
                NoticeVerified => Allow,
                NoticeUnverified => Conditional,
                _ => Deny
            };
        }
        static int Rank(ComplianceReason status) {
            return status switch {
                NoticeMismatch => 3,
                NoticeMissing => 2,
                NoticeUnverified => 1,
                _ => 0
            };
        }
    }
}
