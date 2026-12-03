using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class CategoryProjection(string source, PolicyTerms terms, ComplianceCategoryRouteScope scope,
        IReadOnlyDictionary<(int, int), int>? structuralChoices, HashSet<string> ignored, CancellationToken token) {
        internal static readonly ImmutableSortedSet<string> Empty = ImmutableSortedSet.Create<string>(StringComparer.Ordinal);
        readonly ImmutableArray<ComplianceCategoryOccurrence>.Builder occurrences = ImmutableArray.CreateBuilder<ComplianceCategoryOccurrence>();
        internal static ComplianceCategoryAnalysis Build(ComplianceAlternativeAnalysis alternatives, SpdxParsedExpression? expression,
            PolicyTerms terms, ComplianceCategoryOptions options, IReadOnlyDictionary<(int, int), int>? structuralChoices,
            bool bindingsUsable, bool complete, CancellationToken token) {
            if(options.RouteScope is not ComplianceCategoryRouteScope.Structural and not ComplianceCategoryRouteScope.Allowed)
                throw new ArgumentOutOfRangeException(nameof(options));
            var ignored = CategoryComparison.ReadExclusions(options.IgnoredComparisonCategories, nameof(options), token);
            if(expression is null)
                return new(alternatives, options.RouteScope, null, [], false, complete);
            bool hasRoutes = options.RouteScope == ComplianceCategoryRouteScope.Structural
                ? bindingsUsable : alternatives.Availability == ComplianceRouteAvailability.Available;
            var projection = new CategoryProjection(expression.SourceText, terms, options.RouteScope, structuralChoices, ignored, token);
            var root = projection.Visit(expression.Root, alternatives.Root, hasRoutes, hasRoutes);
            token.ThrowIfCancellationRequested();
            return new(alternatives, options.RouteScope, root, projection.occurrences.ToImmutable(), hasRoutes, complete);
        }
        ComplianceCategoryNode Visit(SpdxExpressionNode node, ComplianceAlternativeNode? alternative, bool inScope, bool required) {
            token.ThrowIfCancellationRequested();
            switch(node) {
                case SpdxGroupExpression group:
                    var child = Visit(group.Inner, alternative?.Children[0], inScope, required);
                    return new(node, alternative, null, [child], child.PossibleCategories, child.RequiredCategories,
                        child.HasLocalRoutes, child.HasPossibleUnclassifiedOccurrence, false);
                case SpdxAndExpression and:
                    return Compound(and, and.Operands, alternative, inScope, required, false);
                case SpdxOrExpression or:
                    return Compound(or, or.Operands, alternative, inScope, required, true);
            }
            var classified = Classify(node, inScope, required);
            occurrences.Add(classified);
            bool hasRoutes = HasRoutes(alternative);
            var tags = Empty;
            if(hasRoutes) {
                foreach(var match in classified.Matches)
                    tags = tags.Union(match.Categories);
            }
            return new(node, alternative, classified, [], tags, tags, hasRoutes, hasRoutes && !classified.IsClassified, false);
        }
        ComplianceCategoryNode Compound(SpdxExpressionNode node, IReadOnlyList<SpdxExpressionNode> operands,
            ComplianceAlternativeNode? alternative, bool inScope, bool required, bool disjunction) {
            int? selected = alternative?.Finding.SelectedIndex;
            if(selected is null && disjunction && structuralChoices?.TryGetValue((node.Span.Start, node.Span.Length), out int boundIndex) == true)
                selected = boundIndex;
            bool open = disjunction && selected is null;
            bool hasRoutes = HasRoutes(alternative);
            var children = ImmutableArray.CreateBuilder<ComplianceCategoryNode>(operands.Count);
            var possible = Empty;
            ImmutableSortedSet<string>? unavoidable = null;
            ImmutableSortedSet<string>? baseline = null;
            bool unclassified = false;
            bool mixed = false;
            int contributors = open && required ? CountContributors(operands, alternative) : 0;
            for(int index = 0; index < operands.Count; index++) {
                var policyChild = alternative?.Children[index];
                bool contributes = hasRoutes && (selected is null || selected == index) && HasRoutes(policyChild);
                var child = Visit(operands[index], policyChild, inScope && contributes,
                    required && contributes && (!open || contributors == 1));
                children.Add(child);
                if(!contributes)
                    continue;
                possible = possible.Union(child.PossibleCategories);
                unavoidable = unavoidable is null ? child.RequiredCategories :
                    open ? unavoidable.Intersect(child.RequiredCategories) : unavoidable.Union(child.RequiredCategories);
                unclassified |= child.HasPossibleUnclassifiedOccurrence;
                if(open && !mixed) {
                    var comparable = Comparable(child.PossibleCategories);
                    if(!comparable.IsEmpty) {
                        baseline ??= comparable;
                        mixed = !baseline.SetEquals(comparable);
                    }
                }
            }
            return new(node, alternative, null, children.MoveToImmutable(), possible, unavoidable ?? Empty, hasRoutes, unclassified, mixed, selected);
        }
        ImmutableSortedSet<string> Comparable(ImmutableSortedSet<string> tags) {
            if(ignored.Count == 0)
                return tags;
            var result = tags;
            foreach(string tag in tags) {
                token.ThrowIfCancellationRequested();
                if(ignored.Contains(tag))
                    result = result.Remove(tag);
            }
            return result;
        }
        int CountContributors(IReadOnlyList<SpdxExpressionNode> operands, ComplianceAlternativeNode? alternative) {
            if(scope == ComplianceCategoryRouteScope.Structural)
                return operands.Count;
            int contributors = 0;
            foreach(var child in alternative!.Children) {
                token.ThrowIfCancellationRequested();
                if(HasRoutes(child) && ++contributors == 2)
                    break;
            }
            return contributors;
        }
        bool HasRoutes(ComplianceAlternativeNode? alternative) {
            return scope == ComplianceCategoryRouteScope.Structural || alternative?.Availability == ComplianceRouteAvailability.Available;
        }
        ComplianceCategoryOccurrence Classify(SpdxExpressionNode node, bool inScope, bool required) {
            string text = source.Substring(node.Span.Start, node.Span.Length);
            if(terms.RewriteAtom(node) is not { } rewrite)
                return new(node.Span, text, null, null, null, [], false, inScope, required);
            ImmutableArray<ComplianceCategoryMatch>.Builder? matches = null;
            bool classified = false;
            if(terms.HasCategoryRules) {
                foreach(var rule in terms.CategoryRules(rewrite)) {
                    matches ??= ImmutableArray.CreateBuilder<ComplianceCategoryMatch>();
                    matches.Add(new(rule.Key.Text, rule.Tags));
                    classified |= rule.IsExact;
                }
            }
            return new(node.Span, text, rewrite.Original.Text, rewrite.Effective?.Text, rewrite.Evidence(),
                matches?.ToImmutable() ?? [], classified, inScope, required);
        }
    }
}
