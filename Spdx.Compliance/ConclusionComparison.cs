using System;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>A parsed expression and the caller's identity and reference scope for its occurrence.</summary>
    public sealed class ComplianceExpressionSource {
        /// <summary>Identifies one occurrence. Use distinct ordinal keys for the declaration and conclusion.</summary>
        /// <param name="key">Nonempty caller-local occurrence key.</param>
        /// <param name="expression">The original parsed SPDX expression, including source text and offsets.</param>
        /// <param name="document">An asserted document identity for reference comparison and resolution, if known.</param>
        public ComplianceExpressionSource(string key, SpdxParsedExpression expression, string? document = null) {
            ArgumentException.ThrowIfNullOrWhiteSpace(key);
            ArgumentNullException.ThrowIfNull(expression);
            if(document is not null)
                ArgumentException.ThrowIfNullOrWhiteSpace(document);
            Key = key;
            Expression = expression;
            Document = document;
        }
        /// <summary>Gets the caller-local source key.</summary>
        public string Key { get; }
        /// <summary>Gets the parse of this occurrence in its original source coordinates.</summary>
        public SpdxParsedExpression Expression { get; }
        /// <summary>Gets the caller's asserted reference scope, when available.</summary>
        public string? Document { get; }
    }
    /// <summary>An exact OR selection batch tied to a source occurrence.</summary>
    public sealed class ConclusionSelection {
        /// <summary>Creates a replay request for the given source key and original expression text.</summary>
        public ConclusionSelection(string sourceKey, OrSelectionSet selections) {
            ArgumentException.ThrowIfNullOrWhiteSpace(sourceKey);
            ArgumentNullException.ThrowIfNull(selections);
            SourceKey = sourceKey;
            Selections = selections;
        }
        /// <summary>Gets the exact caller-local key of the source to which the selections apply.</summary>
        public string SourceKey { get; }
        /// <summary>Gets the exact source text and coordinates, including when the supplied batch is empty.</summary>
        public OrSelectionSet Selections { get; }
    }
    /// <summary>Structural agreement of the original expressions before any OR selections.</summary>
    public enum ConclusionOriginalMatch {
        /// <summary>A required input could not be compared within the applicable limits.</summary>
        NotCompared,
        /// <summary>The original expressions are structurally equal.</summary>
        Equal,
        /// <summary>The original expressions are structurally different.</summary>
        Different,
        /// <summary>Otherwise matching references lack an asserted common scope.</summary>
        ReferenceScopeUnverified
    }
    /// <summary>The structural relationship under the supplied selection or permitted search.</summary>
    public enum ConclusionRelationship {
        /// <summary>Required work could not be completed within applicable limits.</summary>
        NotCompared,
        /// <summary>The original expressions agree and no OR choice is inferred.</summary>
        Equivalent,
        /// <summary>The supplied selection binds and its exact residual agrees with the conclusion.</summary>
        ExplicitSelection,
        /// <summary>Exactly one route through groups and ORs yields the atomic conclusion.</summary>
        UniqueSelection,
        /// <summary>More than one route yields the same atomic conclusion.</summary>
        AmbiguousSelection,
        /// <summary>The supplied selection failed to bind to the original declaration.</summary>
        SelectionRejected,
        /// <summary>A changed compound requires an explicit replay to verify.</summary>
        SelectionRequired,
        /// <summary>The conclusion cannot be obtained by the supplied selection or the supported comparison.</summary>
        Incompatible,
        /// <summary>Otherwise matching references lack an asserted common scope.</summary>
        ReferenceScopeUnverified
    }
    /// <summary>A comparison of two original expressions, with no distribution policy applied.</summary>
    public sealed class ConclusionComparison {
        internal ConclusionComparison(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
            SpdxRegistryIdentity registry, ConclusionOriginalMatch originalMatch, ConclusionRelationship relationship,
            ConclusionSelection? suppliedSelection, ConclusionSelection? inferredSelection, OrSelectionApplication? residual) {
            Declaration = declaration;
            Conclusion = conclusion;
            Registry = registry;
            OriginalMatch = originalMatch;
            Relationship = relationship;
            SuppliedSelection = suppliedSelection;
            InferredSelection = inferredSelection;
            Residual = residual;
        }
        /// <summary>Gets the original declaration occurrence.</summary>
        public ComplianceExpressionSource Declaration { get; }
        /// <summary>Gets the original conclusion occurrence.</summary>
        public ComplianceExpressionSource Conclusion { get; }
        /// <summary>Gets the identity of the registry used to compare known identifiers in their expected roles.</summary>
        public SpdxRegistryIdentity Registry { get; }
        /// <summary>Gets structural agreement before applying choices, independently of residual agreement.</summary>
        public ConclusionOriginalMatch OriginalMatch { get; }
        /// <summary>Gets the structural result after considering any supplied or inferred selection.</summary>
        public ConclusionRelationship Relationship { get; }
        /// <summary>Gets the supplied source-bound selection, including rejected and empty batches, when present.</summary>
        public ConclusionSelection? SuppliedSelection { get; }
        /// <summary>Gets the uniquely inferred batch addressing the original declaration, when found.</summary>
        public ConclusionSelection? InferredSelection { get; }
        /// <summary>Gets the surviving original occurrences after an inferred or successfully bound supplied batch.
        /// The view is also retained when a supplied batch produces a different residual.</summary>
        public OrSelectionApplication? Residual { get; }
    }
}
