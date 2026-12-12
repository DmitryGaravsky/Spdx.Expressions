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
        const string WithSeparator = " WITH ";
        internal string Text => Exception is null ? License : string.Concat(License, WithSeparator, Exception);
        internal string ProjectText(EvidenceBudget? budget, SpdxSourceSpan? span) {
            if(Exception is not { } exception)
                return License;
            budget?.TakeProjectedCharacters(License.Length + WithSeparator.Length + exception.Length, span);
            return string.Concat(License, WithSeparator, exception);
        }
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
        internal TermRewrite? RewriteAtom(SpdxExpressionNode node) {
            var pair = node as SpdxWithExpression;
            if((pair?.Operand ?? node) is not SpdxLicenseExpression license || !PolicyTerm.TryLicense(license, out var term))
                return null;
            if(pair is not null)
                term = term.WithException(pair.ExceptionIdentifier);
            return Rewrite(term);
        }
        internal TermRewrite Rewrite(PolicyTerm term) {
            if(!aliases.TryGetValue(term.Left, out var target))
                return new(term, null, term);
            if(term.Exception is null)
                return new(term, target, target);
            // An input exception cannot be applied to a pair, even when both exceptions are identical.
            if(target.Exception is not null)
                return new(term, target, null);
            var effective = target with { Exception = term.Exception };
            return new(term, target, effective);
        }
        internal bool HasCategoryRules => categories.Count != 0;
        internal IEnumerable<PolicyCategoryRule> CategoryRules(TermRewrite rewrite, bool includeRejectedTarget = false) {
            var original = rewrite.Original;
            var effective = rewrite.Effective;
            bool rejected = includeRejectedTarget && effective is null;
            var target = rejected ? rewrite.RuleTarget : effective;
            var targetLeft = rejected ? ComplianceReviewRuleRoles.RejectedTargetLeft : ComplianceReviewRuleRoles.EffectiveLeft;
            var targetExact = rejected ? ComplianceReviewRuleRoles.RejectedTargetExact : ComplianceReviewRuleRoles.EffectiveExact;
            // Preserve source left/exact order, then add any distinct target left/exact hits.
            if(original.Exception is not null && categories.TryGetValue(original.Left, out var sourceLeftTags)) {
                var roles = ComplianceReviewRuleRoles.SourceLeft | TargetRole(original.Left, target, targetLeft, targetExact);
                yield return new(original.Left, sourceLeftTags, roles);
            }
            if(categories.TryGetValue(original, out var sourceTags)) {
                var roles = ComplianceReviewRuleRoles.SourceExact | TargetRole(original, target, targetLeft, targetExact);
                yield return new(original, sourceTags, roles);
            }
            if(target is not { } mapped || mapped == original)
                yield break;
            if(mapped.Exception is not null && !HasCategoryKey(original, mapped.Left) &&
                categories.TryGetValue(mapped.Left, out var effectiveLeftTags))
                yield return new(mapped.Left, effectiveLeftTags, targetLeft);
            if(!HasCategoryKey(original, mapped) && categories.TryGetValue(mapped, out var effectiveTags))
                yield return new(mapped, effectiveTags, targetExact);
        }
        static ComplianceReviewRuleRoles TargetRole(PolicyTerm key, PolicyTerm? target,
            ComplianceReviewRuleRoles left, ComplianceReviewRuleRoles exact) {
            if(target is not { } term)
                return ComplianceReviewRuleRoles.None;
            if(key == term)
                return exact;
            return term.Exception is not null && key == term.Left ? left : ComplianceReviewRuleRoles.None;
        }
        static bool HasCategoryKey(PolicyTerm term, PolicyTerm key) {
            return key == term || (term.Exception is not null && key == term.Left);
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
                var rewrite = Rewrite(pair);
                if(rewrite.RuleTarget is not null && rewrite.Effective is { } effective)
                    RejectContradiction(profile, pair, effective, field);
            }
        }
        static void RejectContradiction(PolicyProfile profile, PolicyTerm source, PolicyTerm target, string field) {
            if(profile.TryDecision(source, out var original) && profile.TryDecision(target, out var effective) && original != effective)
                throw CompliancePolicy.Invalid($"Conflicting decisions for termAliases mapping '{source.Text}' to '{target.Text}' in {field}.");
        }
    }
    readonly record struct PolicyCategoryRule(PolicyTerm Key, ImmutableArray<string> Tags, ComplianceReviewRuleRoles Roles) {
        internal bool IsExact => (Roles & (ComplianceReviewRuleRoles.SourceExact | ComplianceReviewRuleRoles.EffectiveExact)) != 0;
    }
    readonly record struct TermRewrite(PolicyTerm Original, PolicyTerm? RuleTarget, PolicyTerm? Effective) {
        internal ComplianceTermAlias? Evidence(EvidenceBudget? budget = null, SpdxSourceSpan? span = null) {
            if(RuleTarget is not { } target)
                return null;
            SpdxLicenseRegistry.Default.TryGetLicense(Original.BaseId, out var entry);
            if(Original.License.EndsWith('+'))
                budget?.TakeProjectedCharacters(Original.License.Length, span);
            string originalText = Original.ProjectText(budget, span);
            string targetText = target.ProjectText(budget, span);
            string? effectiveText = Effective == target ? targetText : Effective?.ProjectText(budget, span);
            return new(originalText, Original.License, targetText, effectiveText, entry!.IsDeprecated);
        }
        internal IEnumerable<(PolicyTerm Term, bool OnOriginalLeft)> PresenceTerms() {
            // Keep the original base and plus order used by schema 1. Deduplicate after adding the mapped forms.
            string originalBaseId = Original.BaseId;
            yield return (new(originalBaseId), true);
            if(originalBaseId != Original.License)
                yield return (Original.Left, true);
            if(Original.Exception is not null)
                yield return (Original, false);
            if(RuleTarget is not { } mapped)
                yield break;
            var target = Effective ?? mapped;
            string targetBaseId = target.BaseId;
            if(targetBaseId != originalBaseId && targetBaseId != Original.License)
                yield return (new(targetBaseId), false);
            if(targetBaseId != target.License && target.License != Original.License)
                yield return (target.Left, false);
            if(target.Exception is not null && target != Original)
                yield return (target, false);
        }
    }
}
