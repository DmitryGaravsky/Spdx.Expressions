using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    readonly record struct PolicyTerm(string License, string? Exception = null) {
        internal PolicyTerm Left => new(License);
        internal string BaseId => License.EndsWith('+') ? License[..^1] : License;
        internal string Text => Exception is null ? License : $"{License} WITH {Exception}";
        internal static PolicyTerm Read(string? value, string field, CancellationToken token) {
            string text = CompliancePolicy.RequiredText(value, field);
            var parsed = SpdxExpressionParser.Parse(text, cancellationToken: token);
            if(parsed.Expression?.Root is SpdxLicenseExpression license && TryLicense(license, out var term))
                return term;
            if(parsed.Expression?.Root is SpdxWithExpression { Operand: SpdxLicenseExpression left } pair &&
                TryLicense(left, out term) && SpdxLicenseRegistry.Default.TryGetException(pair.ExceptionIdentifier, out var exception))
                return term with { Exception = exception.Identifier };
            throw CompliancePolicy.Invalid($"{field} requires an exact known SPDX license or WITH pair, got '{text}'.");
        }
        internal static PolicyTerm ReadKind(string? value, string field, bool pair, CancellationToken token) {
            var term = Read(value, field, token);
            if((term.Exception is not null) != pair)
                throw CompliancePolicy.Invalid($"{field} requires {(pair ? "an exact WITH pair" : "a simple license")}, got '{value}'.");
            return term;
        }
        internal static bool TryLicense(SpdxLicenseExpression license, out PolicyTerm term) {
            if(SpdxLicenseRegistry.Default.TryGetLicense(license.Identifier, out var entry)) {
                term = new(license.OrLater ? entry.Identifier + "+" : entry.Identifier);
                return true;
            }
            term = default;
            return false;
        }
        internal PolicyTerm WithException(string exception) {
            string id = SpdxLicenseRegistry.Default.TryGetException(exception, out var known) ? known.Identifier : exception;
            return this with { Exception = id };
        }
    }
    sealed class PolicyTerms {
        readonly FrozenDictionary<PolicyTerm, PolicyTerm> aliases;
        readonly FrozenDictionary<PolicyTerm, ImmutableArray<string>> categories;
        internal PolicyTerms(PolicyInput input, int maxCategoryMemberships, CancellationToken token) {
            var rules = new Dictionary<PolicyTerm, PolicyTerm>();
            if(input.TermAliases is { } mappings) {
                foreach(var (key, value) in mappings) {
                    var from = PolicyTerm.Read(key, "termAliases key", token);
                    var to = PolicyTerm.Read(value, "termAliases value", token);
                    SpdxLicenseRegistry.Default.TryGetLicense(from.BaseId, out var entry);
                    if(from.Exception is not null || (!from.License.EndsWith('+') && !entry!.IsDeprecated))
                        throw CompliancePolicy.Invalid($"termAliases requires a deprecated license ID or an exact plus term, got '{key}'.");
                    if(!rules.TryAdd(from, to))
                        throw CompliancePolicy.Invalid($"Duplicate canonical termAliases key '{from.Text}'.");
                }
            }
            foreach(var (from, to) in rules) {
                token.ThrowIfCancellationRequested();
                if(rules.ContainsKey(to.Left))
                    throw CompliancePolicy.Invalid($"termAliases mapping '{from.Text}' to '{to.Text}' forms an identity, chain or cycle.");
            }
            aliases = rules.ToFrozenDictionary();
            var classification = new Dictionary<PolicyTerm, ImmutableArray<string>>();
            int remaining = maxCategoryMemberships;
            if(input.TermCategories is { } entries) {
                foreach(var (key, values) in entries) {
                    var term = PolicyTerm.Read(key, "termCategories key", token);
                    if(values is null)
                        throw CompliancePolicy.Invalid($"termCategories for '{key}' must be an array.");
                    int cost = Math.Max(1, values.Length);
                    if(cost > remaining) {
                        const string message = "termCategories exceeds the configured category membership limit.";
                        throw new CompliancePolicyException(CompliancePolicyError.InputLimit, message);
                    }
                    remaining -= cost;
                    var tags = ImmutableArray.CreateBuilder<string>(values.Length);
                    var seen = new HashSet<string>(StringComparer.Ordinal);
                    foreach(var value in values) {
                        token.ThrowIfCancellationRequested();
                        string tag = CompliancePolicy.RequiredText(value, "termCategories category");
                        if(!seen.Add(tag))
                            throw CompliancePolicy.Invalid($"Duplicate category '{tag}' for '{key}'.");
                        tags.Add(tag);
                    }
                    if(!classification.TryAdd(term, tags.MoveToImmutable()))
                        throw CompliancePolicy.Invalid($"Duplicate canonical termCategories key '{term.Text}'.");
                }
            }
            categories = classification.ToFrozenDictionary();
        }
        internal TermRewrite Rewrite(PolicyTerm term) {
            if(!aliases.TryGetValue(term.Left, out var target))
                return new(term, null, null);
            if(term.Exception is null)
                return new(term, target, target);
            if(target.Exception is not null)
                return new(term, target, null);
            var effective = target with { Exception = term.Exception };
            return new(term, target, effective);
        }
        internal bool TryCategories(PolicyTerm term, out ImmutableArray<string> matches) {
            return categories.TryGetValue(term, out matches);
        }
        internal void ValidateDecisions(PolicyProfile profile, string field, PolicyChecks checks) {
            if(aliases.Count == 0)
                return;
            foreach(var (source, target) in aliases) {
                checks.Visit();
                RejectContradiction(profile, source, target, field);
            }
            ValidatePairs(profile, profile.AllowedPairs, field, checks);
            ValidatePairs(profile, profile.DeniedPairs, field, checks);
        }
        void ValidatePairs(PolicyProfile profile, FrozenSet<PolicyTerm> configuredPairs, string field, PolicyChecks checks) {
            foreach(var pair in configuredPairs) {
                checks.Visit();
                if(Rewrite(pair).Replacement is { } effective)
                    RejectContradiction(profile, pair, effective, field);
            }
        }
        static void RejectContradiction(PolicyProfile profile, PolicyTerm source, PolicyTerm target, string field) {
            if(profile.TryDecision(source, out var original) && profile.TryDecision(target, out var effective) && original != effective)
                throw CompliancePolicy.Invalid($"Conflicting decisions for termAliases mapping '{source.Text}' to '{target.Text}' in {field}.");
        }
    }
    readonly record struct TermRewrite(PolicyTerm Original, PolicyTerm? RuleTarget, PolicyTerm? Replacement) {
        internal ComplianceTermAlias? Evidence() {
            if(RuleTarget is not { } target)
                return null;
            SpdxLicenseRegistry.Default.TryGetLicense(Original.BaseId, out var entry);
            return new(Original.Text, Original.License, target.Text, Replacement?.Text, entry!.IsDeprecated);
        }
        internal IEnumerable<(string Term, bool OnOriginalLeft)> PresenceTerms() {
            // Keep the original base and plus order used by schema 1. Deduplicate after adding the mapped forms.
            yield return (Original.BaseId, true);
            if(Original.BaseId != Original.License)
                yield return (Original.License, true);
            if(Original.Exception is not null)
                yield return (Original.Text, false);
            if((Replacement ?? RuleTarget) is not { } target)
                yield break;
            if(target.BaseId != Original.BaseId && target.BaseId != Original.License)
                yield return (target.BaseId, false);
            if(target.BaseId != target.License && target.License != Original.License)
                yield return (target.License, false);
            if(target.Exception is not null && target.Text != Original.Text)
                yield return (target.Text, false);
        }
    }
}
