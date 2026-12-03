using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceReviewDisposition;

namespace Spdx.Compliance {
    sealed class ReviewProjection(PolicyTerms terms, ComplianceReviewOptions options, HashSet<string> ignored, CancellationToken token) {
        static readonly ImmutableHashSet<int> EmptyTags = ImmutableHashSet<int>.Empty;
        readonly Dictionary<TermRewrite, AtomEvidence> atoms = new();
        readonly Dictionary<RuleSet, CategoryEvidence> ruleEvidence = new();
        readonly Dictionary<string, int> tagIndexes = new(StringComparer.Ordinal);
        readonly Dictionary<ComplianceAlternativeNode, ChoiceComparison> comparisons = new();
        readonly ImmutableArray<ComplianceReviewOccurrence>.Builder occurrences = ImmutableArray.CreateBuilder<ComplianceReviewOccurrence>();
        readonly ImmutableArray<ComplianceReviewChoice>.Builder choices = ImmutableArray.CreateBuilder<ComplianceReviewChoice>();
        readonly GroupBucket mixed = new(ComplianceReviewGroupKind.MixedAlternatives);
        readonly GroupBucket exceptions = new(ComplianceReviewGroupKind.Exception);
        readonly SortedDictionary<string, GroupBucket> categories = new(StringComparer.Ordinal);
        long memberships;
        long categoryWork;
        internal static ComplianceReviewAnalysis Build(ComplianceAlternativeAnalysis alternatives, SpdxParsedExpression expression,
            ComplianceAlternativeNode root, PolicyTerms terms, ComplianceReviewOptions options, HashSet<string> ignored,
            CancellationToken token) {
            var projection = new ReviewProjection(terms, options, ignored, token);
            try {
                projection.Fold(expression.Root, root, false);
                projection.Collect(expression.Root, root, expression.SourceText, default);
                var groups = projection.BuildGroups();
                token.ThrowIfCancellationRequested();
                return new(alternatives, options, ComplianceReviewStatus.Complete, [], projection.occurrences.ToImmutable(),
                    projection.choices.ToImmutable(), groups);
            }
            catch(ProjectionLimit failure) {
                token.ThrowIfCancellationRequested();
                return new(alternatives, options, ComplianceReviewStatus.Incomplete, [failure.Issue], [], [], []);
            }
        }
        internal static ComplianceReviewOptions SnapshotOptions(ComplianceReviewOptions options, CancellationToken token,
            out HashSet<string> ignored) {
            token.ThrowIfCancellationRequested();
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxGroupMemberships, nameof(options.MaxGroupMemberships));
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxCategoryWork, nameof(options.MaxCategoryWork));
            var ids = options.IgnoredComparisonCategories;
            var copy = ids.IsDefaultOrEmpty ? null : ImmutableArray.CreateBuilder<string>(ids.Length);
            ignored = CategoryComparison.ReadExclusions(ids, nameof(options), token, copy);
            return new() {
                GroupMixedAlternatives = options.GroupMixedAlternatives,
                GroupExceptionPairs = options.GroupExceptionPairs,
                IgnoredComparisonCategories = copy?.MoveToImmutable() ?? [],
                MaxGroupMemberships = options.MaxGroupMemberships,
                MaxCategoryWork = options.MaxCategoryWork
            };
        }
        Summary Fold(SpdxExpressionNode syntax, ComplianceAlternativeNode alternative, bool summarizeTags) {
            token.ThrowIfCancellationRequested();
            if(alternative.Participation == ComplianceRouteParticipation.Discarded ||
                alternative.Availability == ComplianceRouteAvailability.Available)
                return Summary.Empty;
            switch(syntax) {
                case SpdxGroupExpression group:
                    return Fold(group.Inner, alternative.Children[0], summarizeTags);
                case SpdxAndExpression and:
                    return FoldChildren(and.Operands, alternative, summarizeTags, false);
                case SpdxOrExpression or:
                    return FoldChildren(or.Operands, alternative, summarizeTags, true);
            }
            var evidence = GetAtom(syntax);
            if(evidence is null || evidence.Classification.Categories.IsEmpty)
                return Summary.Empty;
            var tags = summarizeTags ? evidence.Classification.ComparisonTags : EmptyTags;
            return new(tags, true, false);
        }
        Summary FoldChildren(IReadOnlyList<SpdxExpressionNode> operands, ComplianceAlternativeNode alternative, bool summarizeTags, bool choice) {
            bool compare = choice && alternative.Finding.SelectedIndex is null;
            var tags = EmptyTags;
            ImmutableHashSet<int>? first = null;
            ImmutableArray<int>.Builder? indexes = null;
            bool hasTags = false;
            bool inherited = false;
            bool difference = false;
            for(int index = 0; index < operands.Count; index++) {
                var child = Fold(operands[index], alternative.Children[index], summarizeTags || compare);
                if(!child.HasTags)
                    continue;
                hasTags = true;
                inherited |= child.Mixed;
                if(choice) {
                    indexes ??= ImmutableArray.CreateBuilder<int>();
                    indexes.Add(index);
                }
                if(summarizeTags)
                    tags = Union(tags, child.Tags, operands[index].Span);
                if(compare && !difference && !child.Tags.IsEmpty) {
                    first ??= child.Tags;
                    difference = !EqualTags(first, child.Tags, operands[index].Span);
                }
            }
            if(choice) {
                var contributing = indexes?.ToImmutable() ?? [];
                comparisons.Add(alternative, new(contributing, compare, difference, compare && inherited));
            }
            return new(tags, hasTags, inherited || difference);
        }
        ImmutableHashSet<int> Union(ImmutableHashSet<int> left, ImmutableHashSet<int> right, SpdxSourceSpan span) {
            if(left.IsEmpty || ReferenceEquals(left, right))
                return right;
            if(left.Count < right.Count)
                (left, right) = (right, left);
            if(right.IsEmpty)
                return left;
            // Keep persistent sets shared and visit only the smaller side of a union.
            var union = left.ToBuilder();
            foreach(int tag in right) {
                ChargeCategoryWork(span);
                union.Add(tag);
            }
            return union.ToImmutable();
        }
        bool EqualTags(ImmutableHashSet<int> left, ImmutableHashSet<int> right, SpdxSourceSpan span) {
            if(ReferenceEquals(left, right))
                return true;
            if(left.Count != right.Count)
                return false;
            foreach(int tag in right) {
                ChargeCategoryWork(span);
                if(!left.Contains(tag))
                    return false;
            }
            return true;
        }
        AtomEvidence? GetAtom(SpdxExpressionNode syntax) {
            if(terms.RewriteAtom(syntax) is not { } rewrite)
                return null;
            if(atoms.TryGetValue(rewrite, out var cached))
                return cached;
            var source = Identity(rewrite.Original);
            var effective = rewrite.Effective is { } mapped ? rewrite.Original == mapped ? source : Identity(mapped) : null;
            var target = rewrite.RuleTarget is { } configured ? rewrite.Effective == configured ? effective : Identity(configured) : null;
            var outcome = target is null ? ComplianceReviewRewrite.None :
                effective is null ? ComplianceReviewRewrite.Conflict : ComplianceReviewRewrite.Applied;
            var classification = GetCategoryEvidence(rewrite, syntax.Span);
            var evidence = new AtomEvidence(source, effective, target, outcome, classification);
            atoms.Add(rewrite, evidence);
            return evidence;
        }
        CategoryEvidence GetCategoryEvidence(TermRewrite rewrite, SpdxSourceSpan span) {
            if(!terms.HasCategoryRules)
                return CategoryEvidence.Empty;
            var key = RuleSet.Read(terms.CategoryRules(rewrite, includeRejectedTarget: true));
            if(key.First is null)
                return CategoryEvidence.Empty;
            if(ruleEvidence.TryGetValue(key, out var cached))
                return cached;
            var matches = ImmutableArray.CreateBuilder<ComplianceReviewRuleMatch>();
            var tags = new SortedSet<string>(StringComparer.Ordinal);
            var comparable = EmptyTags.ToBuilder();
            AddRule(key.First, matches, tags, comparable, span);
            AddRule(key.Second, matches, tags, comparable, span);
            AddRule(key.Third, matches, tags, comparable, span);
            AddRule(key.Fourth, matches, tags, comparable, span);
            var evidence = new CategoryEvidence(matches.ToImmutable(), Freeze(tags), comparable.ToImmutable());
            ruleEvidence.Add(key, evidence);
            return evidence;
        }
        void AddRule(PolicyCategoryRule? rule, ImmutableArray<ComplianceReviewRuleMatch>.Builder matches, SortedSet<string> tags,
            ImmutableHashSet<int>.Builder comparable, SpdxSourceSpan span) {
            if(rule is not { } hit)
                return;
            token.ThrowIfCancellationRequested();
            var match = new ComplianceCategoryMatch(hit.Key.Text, hit.Tags);
            matches.Add(new(match, hit.Roles));
            foreach(string tag in hit.Tags) {
                ChargeCategoryWork(span);
                if(tags.Add(tag) && !ignored.Contains(tag)) {
                    if(!tagIndexes.TryGetValue(tag, out int index)) {
                        index = tagIndexes.Count;
                        tagIndexes.Add(tag, index);
                    }
                    comparable.Add(index);
                }
            }
        }
        static ComplianceReviewTermIdentity Identity(PolicyTerm term) {
            return new(SpdxExpressionKind.License, term.BaseId, term.License.EndsWith('+'), term.Exception);
        }
        static ComplianceReviewTermIdentity UnmappedIdentity(SpdxExpressionNode syntax, string source) {
            var pair = syntax as SpdxWithExpression;
            var operand = pair?.Operand ?? syntax;
            string? exception = pair?.ExceptionIdentifier;
            if(exception is not null && SpdxLicenseRegistry.Default.TryGetException(exception, out var known))
                exception = known.Identifier;
            if(operand is SpdxLicenseExpression license)
                return new(SpdxExpressionKind.License, license.Identifier, license.OrLater, exception);
            return new(SpdxExpressionKind.Reference, source.Substring(operand.Span.Start, operand.Span.Length), false, exception);
        }
        void Collect(SpdxExpressionNode syntax, ComplianceAlternativeNode alternative, string source, Location location) {
            token.ThrowIfCancellationRequested();
            if(location.Discarded is null && location.Available is null && alternative.Availability == ComplianceRouteAvailability.Available)
                location = location with { Available = alternative };
            switch(syntax) {
                case SpdxGroupExpression group:
                    Collect(group.Inner, alternative.Children[0], source, location);
                    return;
                case SpdxAndExpression and:
                    for(int i = 0; i < and.Operands.Count; i++)
                        Collect(and.Operands[i], alternative.Children[i], source, location);
                    return;
                case SpdxOrExpression or:
                    CollectChoice(or, alternative, source, location);
                    return;
            }
            var evidence = GetAtom(syntax);
            var identity = evidence?.Source ?? UnmappedIdentity(syntax, source);
            var tags = evidence?.Classification.Categories ?? [];
            var disposition = location.Discarded is not null ? DiscardedBySelection :
                location.Available is not null ? CoveredByAvailableRoute : tags.IsEmpty ? Untagged : Contributing;
            var occurrence = new ComplianceReviewOccurrence(alternative, identity, evidence?.Effective, evidence?.Target,
                evidence?.Rewrite ?? ComplianceReviewRewrite.None, evidence?.Classification.Matches ?? [], tags, disposition, location.Branch,
                disposition == Contributing ? location.Mixed : null, location.Available, location.Discarded);
            if(disposition == Contributing)
                AddToGroups(occurrence);
            occurrences.Add(occurrence);
        }
        void CollectChoice(SpdxOrExpression syntax, ComplianceAlternativeNode alternative, string source, Location location) {
            comparisons.TryGetValue(alternative, out var comparison);
            var indexes = comparison.OperandIndexes.IsDefault ? [] : comparison.OperandIndexes;
            var choice = new ComplianceReviewChoice(alternative, location.Branch, indexes, comparison.Performed,
                comparison.Difference, comparison.Inherited);
            choices.Add(choice);
            if(choice.IsMixed && location.Mixed is null)
                location = location with { Mixed = choice };
            for(int i = 0; i < syntax.Operands.Count; i++) {
                token.ThrowIfCancellationRequested();
                var branch = new ComplianceReviewChoiceBranch(choice, i);
                var child = location with { Branch = branch };
                if(child.Discarded is null && choice.SelectedIndex is int selected && selected != i)
                    child = child with { Available = null, Discarded = branch };
                Collect(syntax.Operands[i], alternative.Children[i], source, child);
            }
        }
        void AddToGroups(ComplianceReviewOccurrence occurrence) {
            if(options.GroupMixedAlternatives && occurrence.GoverningMixedChoice is not null) {
                ChargeMemberships(1, occurrence.Span);
                mixed.Add(occurrence);
            }
            else if(options.GroupExceptionPairs && (occurrence.SourceTerm.ExceptionIdentifier ?? occurrence.EffectiveTerm?.ExceptionIdentifier) is not null) {
                ChargeMemberships(1, occurrence.Span);
                exceptions.Add(occurrence);
            }
            else {
                ChargeMemberships(occurrence.Categories.Length, occurrence.Span);
                foreach(string tag in occurrence.Categories) {
                    token.ThrowIfCancellationRequested();
                    if(!categories.TryGetValue(tag, out var group)) {
                        group = new(ComplianceReviewGroupKind.Category);
                        categories.Add(tag, group);
                    }
                    group.Add(occurrence);
                }
            }
        }
        void ChargeMemberships(int count, SpdxSourceSpan span) {
            memberships += count;
            if(memberships > options.MaxGroupMemberships)
                throw new ProjectionLimit(new(ComplianceReviewIssueKind.GroupMembershipLimit, null, null, span,
                    options.MaxGroupMemberships, memberships));
        }
        void ChargeCategoryWork(SpdxSourceSpan span) {
            token.ThrowIfCancellationRequested();
            if(++categoryWork > options.MaxCategoryWork)
                throw new ProjectionLimit(new(ComplianceReviewIssueKind.CategoryWorkLimit, null, null, span, options.MaxCategoryWork, categoryWork));
        }
        ImmutableArray<ComplianceReviewGroup> BuildGroups() {
            var groups = ImmutableArray.CreateBuilder<ComplianceReviewGroup>();
            if(!mixed.IsEmpty)
                groups.Add(mixed.Build(null, token));
            if(!exceptions.IsEmpty)
                groups.Add(exceptions.Build(null, token));
            foreach(var (tag, group) in categories) {
                token.ThrowIfCancellationRequested();
                groups.Add(group.Build(tag, token));
            }
            return groups.ToImmutable();
        }
        ImmutableArray<string> Freeze(SortedSet<string> tags) {
            var result = ImmutableArray.CreateBuilder<string>(tags.Count);
            foreach(string tag in tags) {
                token.ThrowIfCancellationRequested();
                result.Add(tag);
            }
            return result.MoveToImmutable();
        }
        sealed class GroupBucket(ComplianceReviewGroupKind kind) {
            readonly SortedDictionary<string, ImmutableArray<ComplianceReviewOccurrence>.Builder> terms = new(StringComparer.Ordinal);
            internal bool IsEmpty => terms.Count == 0;
            internal void Add(ComplianceReviewOccurrence occurrence) {
                var key = occurrence.DisplayTerm;
                if(!terms.TryGetValue(key, out var items)) {
                    items = ImmutableArray.CreateBuilder<ComplianceReviewOccurrence>();
                    terms.Add(key, items);
                }
                items.Add(occurrence);
            }
            internal ComplianceReviewGroup Build(string? categoryId, CancellationToken token) {
                var result = ImmutableArray.CreateBuilder<ComplianceReviewTerm>(terms.Count);
                foreach(var (key, items) in terms) {
                    token.ThrowIfCancellationRequested();
                    result.Add(new(key, items.ToImmutable()));
                }
                return new(kind, categoryId, result.MoveToImmutable());
            }
        }
        sealed class ProjectionLimit(ComplianceReviewIssue issue) : Exception {
            internal ComplianceReviewIssue Issue { get; } = issue;
        }
        sealed record AtomEvidence(ComplianceReviewTermIdentity Source, ComplianceReviewTermIdentity? Effective,
            ComplianceReviewTermIdentity? Target, ComplianceReviewRewrite Rewrite, CategoryEvidence Classification);
        sealed record CategoryEvidence(ImmutableArray<ComplianceReviewRuleMatch> Matches, ImmutableArray<string> Categories,
            ImmutableHashSet<int> ComparisonTags) {
            internal static readonly CategoryEvidence Empty = new([], [], EmptyTags);
        }
        readonly record struct RuleSet(PolicyCategoryRule? First, PolicyCategoryRule? Second, PolicyCategoryRule? Third,
            PolicyCategoryRule? Fourth) {
            internal static RuleSet Read(IEnumerable<PolicyCategoryRule> rules) {
                using var hits = rules.GetEnumerator();
                // A rewrite reaches exact and left-operand rules for the source and for either the effective or rejected target.
                var key = new RuleSet(Next(hits), Next(hits), Next(hits), Next(hits));
                if(hits.MoveNext())
                    throw new InvalidOperationException("An atomic rewrite matched more than four category rules.");
                return key;
            }
            static PolicyCategoryRule? Next(IEnumerator<PolicyCategoryRule> hits) {
                return hits.MoveNext() ? hits.Current : null;
            }
        }
        readonly record struct Summary(ImmutableHashSet<int> Tags, bool HasTags, bool Mixed) {
            internal static Summary Empty => new(EmptyTags, false, false);
        }
        readonly record struct ChoiceComparison(ImmutableArray<int> OperandIndexes, bool Performed, bool Difference, bool Inherited);
        readonly record struct Location(ComplianceReviewChoiceBranch? Branch, ComplianceReviewChoice? Mixed,
            ComplianceAlternativeNode? Available, ComplianceReviewChoiceBranch? Discarded);
    }
}
