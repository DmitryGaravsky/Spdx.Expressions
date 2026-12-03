using System.Collections.Immutable;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>Defines which remaining routes contribute to category summaries.</summary>
    public enum ComplianceCategoryRouteScope {
        /// <summary>All structural routes consistent with the accepted choices, including denied and unresolved routes.</summary>
        Structural,
        /// <summary>Only routes that can reach Allow by recording choices with the evidence already supplied.</summary>
        Allowed
    }
    /// <summary>Settings for a category projection of already evaluated alternatives.</summary>
    public sealed class ComplianceCategoryOptions {
        /// <summary>Gets the scope used for possible and required category sets.</summary>
        public ComplianceCategoryRouteScope RouteScope { get; init; }
        /// <summary>Gets ordinal category IDs excluded from mixed-alternative comparison.
        /// Exclusion affects only the mixed flag; the category evidence and sets retain these IDs.</summary>
        public ImmutableArray<string> IgnoredComparisonCategories { get; init; } = [];
    }
    /// <summary>One exact policy classification contributing tags to an occurrence.</summary>
    /// <param name="Term">The canonical policy key, including any plus or WITH qualifier.</param>
    /// <param name="Categories">The configured ordinal category IDs in policy order. May be empty.</param>
    public sealed record ComplianceCategoryMatch(string Term, ImmutableArray<string> Categories);
    /// <summary>Category evidence for one original atomic term. WITH and its left operand form a single occurrence.</summary>
    public sealed class ComplianceCategoryOccurrence {
        internal ComplianceCategoryOccurrence(SpdxSourceSpan span, string text, string? canonicalTerm, string? effectiveTerm,
            ComplianceTermAlias? alias, ImmutableArray<ComplianceCategoryMatch> matches, bool classified, bool inScope, bool required) {
            Span = span;
            Text = text;
            CanonicalTerm = canonicalTerm;
            EffectiveTerm = effectiveTerm;
            TermAlias = alias;
            Matches = matches;
            IsClassified = classified;
            IsInScope = inScope;
            IsRequired = required;
        }
        /// <summary>Gets the exact original UTF-16 range of the term.</summary>
        public SpdxSourceSpan Span { get; }
        /// <summary>Gets the verbatim term from the original expression.</summary>
        public string Text { get; }
        /// <summary>Gets the original term with known SPDX casing, or null when the base license is unknown or a reference.</summary>
        public string? CanonicalTerm { get; }
        /// <summary>Gets the effective term after any rewrite. Null when there is no canonical term or the rewrite would stack two exceptions.</summary>
        public string? EffectiveTerm { get; }
        /// <summary>Gets the policy rewrite evidence, when applicable.</summary>
        public ComplianceTermAlias? TermAlias { get; }
        /// <summary>Gets exact matched category rules, including those on original or effective left operands of WITH.</summary>
        public ImmutableArray<ComplianceCategoryMatch> Matches { get; }
        /// <summary>Gets whether the exact original or effective term has a classification.
        /// An explicit empty entry counts as classified. Left-operand tags alone leave a WITH term unclassified.</summary>
        public bool IsClassified { get; }
        /// <summary>Gets whether this occurrence participates in at least one route in the whole-expression scope.</summary>
        public bool IsInScope { get; }
        /// <summary>Gets whether this specific occurrence participates in every considered whole-expression route, if any.</summary>
        public bool IsRequired { get; }
    }
    /// <summary>A category projection node retaining the original group, operator or atomic term.</summary>
    public sealed class ComplianceCategoryNode {
        internal ComplianceCategoryNode(SpdxExpressionNode syntax, ComplianceAlternativeNode? alternative, ComplianceCategoryOccurrence? occurrence,
            ImmutableArray<ComplianceCategoryNode> children, ImmutableSortedSet<string> possible, ImmutableSortedSet<string> required,
            bool hasRoutes, bool hasUnclassified, bool mixed, int? selectedIndex = null) {
            Syntax = syntax;
            Alternative = alternative;
            Occurrence = occurrence;
            Children = children;
            PossibleCategories = possible;
            RequiredCategories = required;
            HasLocalRoutes = hasRoutes;
            HasPossibleUnclassifiedOccurrence = hasUnclassified;
            IsMixedChoice = mixed;
            SelectedIndex = selectedIndex;
        }
        /// <summary>Gets the original parser-owned syntax and source range.</summary>
        public SpdxExpressionNode Syntax { get; }
        /// <summary>Gets local policy availability and participation when an evaluated alternative is available.</summary>
        public ComplianceAlternativeNode? Alternative { get; }
        /// <summary>Gets category evidence when this node is an atomic term.</summary>
        public ComplianceCategoryOccurrence? Occurrence { get; }
        /// <summary>Gets all children in source order, including nested and inactive alternatives.</summary>
        public ImmutableArray<ComplianceCategoryNode> Children { get; }
        /// <summary>Gets whether this subtree has a route locally in the selected scope, before ancestor constraints.</summary>
        public bool HasLocalRoutes { get; }
        /// <summary>Gets the union of categories across local routes, in ordinal order.</summary>
        public ImmutableSortedSet<string> PossibleCategories { get; }
        /// <summary>Gets the intersection of categories across local routes, in ordinal order. Empty when there are no local routes.</summary>
        public ImmutableSortedSet<string> RequiredCategories { get; }
        /// <summary>Gets whether at least one local route contains an unclassified occurrence.</summary>
        public bool HasPossibleUnclassifiedOccurrence { get; }
        /// <summary>Gets whether this open OR has distinct nonempty direct branch category sets after configured exclusions.</summary>
        public bool IsMixedChoice { get; }
        /// <summary>Gets the selected direct child index at a bound OR, or null when this node has no bound choice.</summary>
        public int? SelectedIndex { get; }
    }
    /// <summary>Category evidence and route summaries for a single license declaration.</summary>
    public sealed class ComplianceCategoryAnalysis {
        internal ComplianceCategoryAnalysis(ComplianceAlternativeAnalysis alternatives, ComplianceCategoryRouteScope routeScope,
            ComplianceCategoryNode? root, ImmutableArray<ComplianceCategoryOccurrence> occurrences, bool hasRoutes, bool complete) {
            Alternatives = alternatives;
            RouteScope = routeScope;
            Root = root;
            Occurrences = occurrences;
            HasConsideredRoutes = hasRoutes;
            IsComplete = complete;
        }
        /// <summary>Gets the underlying decision, policy identity, source text and policy route analysis.</summary>
        public ComplianceAlternativeAnalysis Alternatives { get; }
        /// <summary>Gets the route scope actually used.</summary>
        public ComplianceCategoryRouteScope RouteScope { get; }
        /// <summary>Gets the original tree enriched with category evidence when the syntax was admitted.</summary>
        public ComplianceCategoryNode? Root { get; }
        /// <summary>Gets all atomic occurrences in source order, including repeated, discarded and unclassified terms.</summary>
        public ImmutableArray<ComplianceCategoryOccurrence> Occurrences { get; }
        /// <summary>Gets whether the chosen scope contains any whole-expression route under the supplied choices.</summary>
        public bool HasConsideredRoutes { get; }
        /// <summary>Gets whether expression limits permitted complete inspection of the supplied field.</summary>
        public bool IsComplete { get; }
        /// <summary>Gets categories present in at least one considered whole-expression route.</summary>
        public ImmutableSortedSet<string> PossibleCategories => HasConsideredRoutes ? Root!.PossibleCategories : CategoryProjection.Empty;
        /// <summary>Gets categories present in every considered whole-expression route. Empty when there are no routes.</summary>
        public ImmutableSortedSet<string> RequiredCategories => HasConsideredRoutes ? Root!.RequiredCategories : CategoryProjection.Empty;
        /// <summary>Gets whether any considered whole-expression route contains an unclassified occurrence.</summary>
        public bool HasPossibleUnclassifiedOccurrence => HasConsideredRoutes && Root!.HasPossibleUnclassifiedOccurrence;
    }
}
