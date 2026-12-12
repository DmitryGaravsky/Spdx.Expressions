using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    sealed record ProfileInput(string?[]? Allow, string?[]? Deny, string?[]? AllowExactPairs,
        string?[]? DenyExactPairs, string?[]? PreferredLicenses,
        NoticeInput?[]? Notices, string?[]? Prohibitions) {
        internal bool ReplacesDecisions => Allow is not null || Deny is not null ||
            AllowExactPairs is not null || DenyExactPairs is not null;
    }
    readonly record struct PolicyPresence(FrozenDictionary<PolicyTerm, string> Global, FrozenDictionary<PolicyTerm, string> Local) {
        internal static PolicyPresence Empty => new(FrozenDictionary<PolicyTerm, string>.Empty, FrozenDictionary<PolicyTerm, string>.Empty);
        internal bool IsEmpty => Global.Count == 0 && Local.Count == 0;
        internal IEnumerable<(ComplianceFinding Finding, string Term, bool OnOriginalLeft)> Find(TermRewrite rewrite,
            CancellationToken token, EvidenceBudget? budget = null, SpdxSourceSpan? span = null) {
            if(IsEmpty)
                yield break;
            foreach(var (key, onOriginalLeft) in rewrite.PresenceTerms()) {
                token.ThrowIfCancellationRequested();
                budget?.TakeWork(span: span);
                bool global = Global.TryGetValue(key, out string? matched);
                if(!global && !Local.TryGetValue(key, out matched))
                    continue;
                var finding = new ComplianceFinding(Deny, ProhibitedPresence);
                if(global || rewrite.RuleTarget is not null || (rewrite.Original.Exception is not null && key == rewrite.Original)) {
                    // A budgeted caller receives the established match before projecting optional alias evidence.
                    var alias = budget is null ? rewrite.Evidence() : null;
                    finding = finding with { TermAlias = alias, ProhibitedTerm = matched };
                }
                yield return (finding, matched!, onOriginalLeft);
            }
        }
    }
    sealed record PolicyProfile(FrozenSet<PolicyTerm> Allowed, FrozenSet<PolicyTerm> Denied,
        FrozenSet<PolicyTerm> AllowedPairs, FrozenSet<PolicyTerm> DeniedPairs, ComplianceLicensePreferences Preferences,
        FrozenDictionary<PolicyTerm, string> Prohibitions, NoticeRule? LegacyNotice, PolicyNotices Notices) {
        internal static FrozenDictionary<string, PolicyProfile> Read(PolicyInput policy, PolicyTerms terms,
            ComplianceLimits limits, JsonSerializerOptions json, CancellationToken token) {
            if(policy.Notice is not null && policy.Notices is not null)
                throw CompliancePolicy.Invalid("Specify either notice or notices in the base policy.");
            var baseline = new PolicyProfile(ReadTerms(policy.Allow, false, "allow", token),
                ReadTerms(policy.Deny, false, "deny", token), ReadTerms(policy.AllowExactPairs, true, "allowExactPairs", token),
                ReadTerms(policy.DenyExactPairs, true, "denyExactPairs", token), ReadPreferences(policy.PreferredLicenses, token),
                FrozenDictionary<PolicyTerm, string>.Empty, ReadLegacyNotice(policy.Notice, token),
                PolicyNotices.Read(policy.Notices, terms, limits, "notices", token));
            var checks = new PolicyChecks(limits.MaxEffectivePolicyChecks, token);
            baseline.Validate("base policy", terms, checks, true, true);
            var profiles = new Dictionary<string, PolicyProfile>(StringComparer.Ordinal) { ["default"] = baseline };
            foreach(var (name, value) in policy.Profiles ?? []) {
                token.ThrowIfCancellationRequested();
                CompliancePolicy.RequiredText(name, "profiles key");
                string field = $"profiles.{name}";
                bool extended = policy.SchemaVersion == CompliancePolicy.ExtendedSchema;
                if(value.ValueKind == JsonValueKind.Array) {
                    var entries = Deserialize<string?[]>(value, json, field);
                    var prohibited = ReadPresence(entries, extended, field, token);
                    if(prohibited.Count == 0 && name != "default")
                        throw CompliancePolicy.Invalid($"{field} must contain a prohibited license.");
                    profiles[name] = baseline with { Prohibitions = prohibited };
                    continue;
                }
                if(!extended || value.ValueKind != JsonValueKind.Object)
                    throw CompliancePolicy.Invalid($"{field} must be {(extended ? "an array or an override object" : "an array")}.");
                var input = ReadOverrides(value, field, json, token);
                var merged = baseline.Merge(input, terms, limits, field, token);
                merged.Validate(field, terms, checks, input.ReplacesDecisions, input.Notices is not null);
                profiles[name] = merged;
            }
            token.ThrowIfCancellationRequested();
            return profiles.ToFrozenDictionary(StringComparer.Ordinal);
        }
        static ProfileInput ReadOverrides(JsonElement value, string field, JsonSerializerOptions json, CancellationToken token) {
            foreach(var property in value.EnumerateObject()) {
                token.ThrowIfCancellationRequested();
                if(property.Value.ValueKind != JsonValueKind.Array)
                    throw CompliancePolicy.Invalid($"{field}.{property.Name} must be an array.");
            }
            return Deserialize<ProfileInput>(value, json, field);
        }
        static T Deserialize<T>(JsonElement value, JsonSerializerOptions json, string field) {
            try {
                return value.Deserialize<T>(json)!;
            }
            catch(JsonException exception) {
                throw new CompliancePolicyException(CompliancePolicyError.InvalidPolicy,
                    $"Invalid {field}. {exception.Message}", exception);
            }
        }
        PolicyProfile Merge(ProfileInput input, PolicyTerms terms, ComplianceLimits limits, string field, CancellationToken token) {
            return this with {
                Allowed = input.Allow is null ? Allowed : ReadTerms(input.Allow, false, field + ".allow", token),
                Denied = input.Deny is null ? Denied : ReadTerms(input.Deny, false, field + ".deny", token),
                AllowedPairs = input.AllowExactPairs is null ? AllowedPairs :
                    ReadTerms(input.AllowExactPairs, true, field + ".allowExactPairs", token),
                DeniedPairs = input.DenyExactPairs is null ? DeniedPairs :
                    ReadTerms(input.DenyExactPairs, true, field + ".denyExactPairs", token),
                Preferences = input.PreferredLicenses is null ? Preferences : ReadPreferences(input.PreferredLicenses, token),
                Prohibitions = ReadPresence(input.Prohibitions, true, field + ".prohibitions", token),
                LegacyNotice = input.Notices is null ? LegacyNotice : null,
                Notices = input.Notices is null ? Notices : PolicyNotices.Read(input.Notices, terms, limits, field + ".notices", token)
            };
        }
        internal bool TryDecision(PolicyTerm term, out ComplianceDecision decision) {
            var allowed = term.Exception is null ? Allowed : AllowedPairs;
            var denied = term.Exception is null ? Denied : DeniedPairs;
            if(denied.Contains(term)) {
                decision = ComplianceDecision.Deny;
                return true;
            }
            decision = ComplianceDecision.Allow;
            return allowed.Contains(term);
        }
        void Validate(string field, PolicyTerms terms, PolicyChecks checks, bool decisionsChanged, bool noticesChanged) {
            if(decisionsChanged) {
                CheckDisjoint(Allowed, Denied, field, checks);
                CheckDisjoint(AllowedPairs, DeniedPairs, field, checks);
                terms.ValidateDecisions(this, field, checks);
            }
            if(decisionsChanged || noticesChanged) {
                if(LegacyNotice is { } legacy && TryDecision(new(legacy.License), out _))
                    throw CompliancePolicy.Invalid($"{field}: notice requires an unlisted license.");
                Notices.Validate(this, field, checks);
            }
        }
        static void CheckDisjoint(FrozenSet<PolicyTerm> allowed, FrozenSet<PolicyTerm> denied, string field, PolicyChecks checks) {
            var smaller = allowed.Count <= denied.Count ? allowed : denied;
            var larger = ReferenceEquals(smaller, allowed) ? denied : allowed;
            foreach(var term in smaller) {
                checks.Visit();
                if(larger.Contains(term))
                    throw CompliancePolicy.Invalid($"Conflicting allow and deny rules for '{term.Text}' in {field}.");
            }
        }
        static ComplianceLicensePreferences ReadPreferences(string?[]? ids, CancellationToken token) {
            return ids is { Length: > 0 } ? new(ids, true, token) : ComplianceLicensePreferences.Empty;
        }
        static FrozenSet<PolicyTerm> ReadTerms(string?[]? values, bool pair, string field, CancellationToken token) {
            if(values is not { Length: > 0 })
                return FrozenSet<PolicyTerm>.Empty;
            var terms = new HashSet<PolicyTerm>();
            foreach(var value in values) {
                var term = PolicyTerm.ReadKind(value, field, pair, token);
                if(!terms.Add(term))
                    throw CompliancePolicy.Invalid($"Duplicate rule for '{term.Text}' in {field}.");
            }
            return terms.ToFrozenSet();
        }
        internal static FrozenDictionary<PolicyTerm, string> ReadPresence(string?[]? values, bool allowPair, string field, CancellationToken token) {
            if(values is not { Length: > 0 })
                return FrozenDictionary<PolicyTerm, string>.Empty;
            var terms = new Dictionary<PolicyTerm, string>();
            foreach(var value in values) {
                var term = allowPair ? PolicyTerm.Read(value, field, token) : PolicyTerm.ReadKind(value, field, false, token);
                string text = term.Text;
                if(!terms.TryAdd(term, text))
                    throw CompliancePolicy.Invalid($"Duplicate presence rule for '{text}' in {field}.");
            }
            return terms.ToFrozenDictionary();
        }
        static NoticeRule? ReadLegacyNotice(NoticeRule? notice, CancellationToken token) {
            if(notice is null)
                return null;
            var term = PolicyTerm.ReadKind(notice.License, "notice.license", false, token);
            SpdxLicenseRegistry.Default.TryGetLicense(term.BaseId, out var entry);
            if(term.License.EndsWith('+') || entry!.IsDeprecated || !Input.IsRelativeFile(notice.File) || !Input.IsDigest(notice.Sha256))
                throw CompliancePolicy.Invalid("notice requires an unlisted, nondeprecated license, a relative file and a SHA-256 digest.");
            return new(term.License, notice.File, notice.Sha256.ToLowerInvariant());
        }
    }
    sealed class PolicyChecks(int remaining, CancellationToken token) {
        internal void Visit() {
            token.ThrowIfCancellationRequested();
            if(remaining-- == 0) {
                const string message = "Validating effective profiles exceeds the configured policy check limit.";
                throw new CompliancePolicyException(CompliancePolicyError.InputLimit, message);
            }
        }
    }
}
