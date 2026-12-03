using System;
using System.Collections.Immutable;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>Controls comparison, grouping and the size of one residual review projection.</summary>
    public sealed class ComplianceReviewOptions {
        /// <summary>Gets whether mixed occurrences are grouped together before exception or category grouping. Default true.</summary>
        public bool GroupMixedAlternatives { get; init; } = true;
        /// <summary>Gets whether classified pairs outside an emitted mixed group are grouped together. Default true.</summary>
        public bool GroupExceptionPairs { get; init; } = true;
        /// <summary>Gets distinct ordinal category IDs excluded only from branch comparison. Default empty.</summary>
        public ImmutableArray<string> IgnoredComparisonCategories { get; init; } = [];
        /// <summary>Gets the inclusive maximum number of distinct group and occurrence links. Default 65,536.</summary>
        public int MaxGroupMemberships { get; init; } = 65_536;
        /// <summary>Gets the positive, inclusive category work budget, independent of <see cref="MaxGroupMemberships"/>.
        /// Default 1,048,576.</summary>
        /// <remarks>This safeguard counts category tag visits during rule collection and branch set operations.
        /// The number of work units needed for a declaration can change with the implementation.
        /// A larger budget can complete a query that reported <see cref="ComplianceReviewIssueKind.CategoryWorkLimit"/>.</remarks>
        public int MaxCategoryWork { get; init; } = 1_048_576;
    }
    /// <summary>Whether the query could fully explain residual concerns.</summary>
    public enum ComplianceReviewStatus {
        /// <summary>All applicable classification and grouping work finished.</summary>
        Complete,
        /// <summary>The declaration, profile or recorded choices did not admit a review projection.</summary>
        Unavailable,
        /// <summary>A native or review budget prevented the query from completing.</summary>
        Incomplete
    }
    /// <summary>Origin of a gap that prevents a complete review.</summary>
    public enum ComplianceReviewIssueKind {
        /// <summary>The original evaluation or its context prevented projection. Inspect the native reason.</summary>
        Evaluation,
        /// <summary>The requested maximum number of group memberships was exceeded.</summary>
        GroupMembershipLimit,
        /// <summary>The category work ceiling in <see cref="ComplianceReviewOptions.MaxCategoryWork"/> was exceeded.</summary>
        CategoryWorkLimit
    }
    /// <summary>A cause that prevented the query from returning complete groups.</summary>
    public sealed class ComplianceReviewIssue {
        internal ComplianceReviewIssue(ComplianceReviewIssueKind kind, ComplianceReason? reason, ComplianceFinding? finding,
            SpdxSourceSpan? span, int? limit = null, long? observedLowerBound = null) {
            Kind = kind;
            Reason = reason;
            Finding = finding;
            Span = span;
            Limit = limit;
            ObservedLowerBound = observedLowerBound;
        }
        /// <summary>Gets the source of the gap.</summary>
        public ComplianceReviewIssueKind Kind { get; }
        /// <summary>Gets the native reason when the gap arose from the original evaluation or its context.</summary>
        public ComplianceReason? Reason { get; }
        /// <summary>Gets the original finding, including native diagnostics where applicable, if the evaluation recorded one for this cause.</summary>
        public ComplianceFinding? Finding { get; }
        /// <summary>Gets the original UTF-16 range of the gap, when known.</summary>
        public SpdxSourceSpan? Span { get; }
        /// <summary>Gets the review budget that was exceeded, if any. Native diagnostic details remain on the finding.</summary>
        public int? Limit { get; }
        /// <summary>Gets a lower bound on the number of review budget units required, when a review limit was exceeded.</summary>
        public long? ObservedLowerBound { get; }
    }
    /// <summary>Placement of an atomic occurrence after selection and local availability are applied.</summary>
    public enum ComplianceReviewDisposition {
        /// <summary>The occurrence contributes to the residual groups.</summary>
        Contributing,
        /// <summary>An accepted choice excludes the occurrence.</summary>
        DiscardedBySelection,
        /// <summary>The occurrence lies in a subtree with a fully available local route.</summary>
        CoveredByAvailableRoute,
        /// <summary>The occurrence survived pruning and has no classification tags.</summary>
        Untagged
    }
    /// <summary>Application of a configured alias to one atomic occurrence.</summary>
    public enum ComplianceReviewRewrite {
        /// <summary>No alias applied.</summary>
        None,
        /// <summary>The alias defines an effective term independently of the policy decision.</summary>
        Applied,
        /// <summary>The source and alias target both carry exceptions, so the rewrite has no effective term.</summary>
        Conflict
    }
    /// <summary>A structured atomic identity using catalogue spelling where known.</summary>
    /// <remarks>Equality uses operand kind, identifier, plus qualifier and exception identifier.
    /// Identifiers are compared ordinally after the identity is formed. Equal identities can come from different analyses.</remarks>
    public sealed class ComplianceReviewTermIdentity : IEquatable<ComplianceReviewTermIdentity> {
        internal ComplianceReviewTermIdentity(SpdxExpressionKind operandKind, string identifier, bool orLater, string? exceptionIdentifier) {
            OperandKind = operandKind;
            Identifier = identifier;
            OrLater = orLater;
            ExceptionIdentifier = exceptionIdentifier;
            string operand = orLater ? identifier + "+" : identifier;
            Text = exceptionIdentifier is null ? operand : $"{operand} WITH {exceptionIdentifier}";
        }
        /// <summary>Gets License or Reference, identifying the operand even when an exception is present.</summary>
        public SpdxExpressionKind OperandKind { get; }
        /// <summary>Gets the license identifier without plus, or the complete possibly qualified license reference.</summary>
        public string Identifier { get; }
        /// <summary>Gets whether the license carries an adjacent plus qualifier.</summary>
        public bool OrLater { get; }
        /// <summary>Gets the exception identifier for a WITH pair, or null for a bare operand.</summary>
        public string? ExceptionIdentifier { get; }
        /// <summary>Gets the formatted term in catalogue casing where known.</summary>
        public string Text { get; }
        /// <summary>Determines whether the other identity has the same structured components.</summary>
        public bool Equals(ComplianceReviewTermIdentity? other) {
            return other is not null && OperandKind == other.OperandKind && OrLater == other.OrLater &&
                string.Equals(Identifier, other.Identifier, StringComparison.Ordinal) &&
                string.Equals(ExceptionIdentifier, other.ExceptionIdentifier, StringComparison.Ordinal);
        }
        /// <summary>Determines whether the object is a term identity with the same structured components.</summary>
        public override bool Equals(object? obj) {
            return Equals(obj as ComplianceReviewTermIdentity);
        }
        /// <summary>Returns a hash code for the structured components used in equality.</summary>
        public override int GetHashCode() {
            var hash = new HashCode();
            hash.Add(OperandKind);
            hash.Add(Identifier, StringComparer.Ordinal);
            hash.Add(OrLater);
            hash.Add(ExceptionIdentifier, StringComparer.Ordinal);
            return hash.ToHashCode();
        }
        /// <summary>Determines whether both identities are null or have the same structured components.</summary>
        public static bool operator ==(ComplianceReviewTermIdentity? left, ComplianceReviewTermIdentity? right) {
            return left is null ? right is null : left.Equals(right);
        }
        /// <summary>Determines whether the identities differ, including when exactly one is null.</summary>
        public static bool operator !=(ComplianceReviewTermIdentity? left, ComplianceReviewTermIdentity? right) {
            return !(left == right);
        }
    }
    /// <summary>Why an exact classification rule was reached. One rule can have several roles.</summary>
    [Flags]
    public enum ComplianceReviewRuleRoles {
        /// <summary>No role.</summary>
        None = 0,
        /// <summary>Matches the entire source term.</summary>
        SourceExact = 1,
        /// <summary>Matches the left operand of the source pair, preserving any plus qualifier.</summary>
        SourceLeft = 2,
        /// <summary>Matches the entire effective term.</summary>
        EffectiveExact = 4,
        /// <summary>Matches the left operand of the effective pair, preserving any plus qualifier.</summary>
        EffectiveLeft = 8,
        /// <summary>Matches the entire rejected alias target for review only.</summary>
        RejectedTargetExact = 16,
        /// <summary>Matches the left operand of the rejected alias target for review only.</summary>
        RejectedTargetLeft = 32
    }
    /// <summary>A distinct exact classification rule with all applicable matching roles.</summary>
    public sealed class ComplianceReviewRuleMatch {
        internal ComplianceReviewRuleMatch(ComplianceCategoryMatch rule, ComplianceReviewRuleRoles roles) {
            Rule = rule;
            Roles = roles;
        }
        /// <summary>Gets the exact policy key and its tags in policy order, including explicitly empty rules.</summary>
        public ComplianceCategoryMatch Rule { get; }
        /// <summary>Gets all ways the occurrence reached this rule.</summary>
        public ComplianceReviewRuleRoles Roles { get; }
    }
    /// <summary>Source coordinates of a containing operand. This evidence does not authorize replay.</summary>
    public sealed class ComplianceReviewChoiceBranch {
        internal ComplianceReviewChoiceBranch(ComplianceReviewChoice choice, int operandIndex) {
            Choice = choice;
            OperandIndex = operandIndex;
        }
        /// <summary>Gets the enclosing choice. Its own enclosing branch continues the path toward the source root.</summary>
        public ComplianceReviewChoice Choice { get; }
        /// <summary>Gets the zero-based direct operand index in the enclosing OR.</summary>
        public int OperandIndex { get; }
        /// <summary>Gets the original UTF-16 span of that direct operand.</summary>
        public SpdxSourceSpan Span => Choice.Alternative.Children[OperandIndex].Finding.Span!.Value;
    }
    /// <summary>Residual branch comparison and source context for one original OR.</summary>
    public sealed class ComplianceReviewChoice {
        internal ComplianceReviewChoice(ComplianceAlternativeNode alternative, ComplianceReviewChoiceBranch? enclosingBranch,
            ImmutableArray<int> contributingOperandIndexes, bool comparisonPerformed, bool directDifference, bool inheritedMixing) {
            Alternative = alternative;
            EnclosingBranch = enclosingBranch;
            ContributingOperandIndexes = contributingOperandIndexes;
            ComparisonPerformed = comparisonPerformed;
            HasDirectDifference = directDifference;
            HasInheritedMixing = inheritedMixing;
        }
        /// <summary>Gets the original OR finding, participation and local availability.</summary>
        public ComplianceAlternativeNode Alternative { get; }
        /// <summary>Gets the OR's original UTF-16 span.</summary>
        public SpdxSourceSpan Span => Alternative.Finding.Span!.Value;
        /// <summary>Gets the nearest enclosing OR and the operand containing this choice, if any.</summary>
        public ComplianceReviewChoiceBranch? EnclosingBranch { get; }
        /// <summary>Gets the zero-based direct operand index selected by an accepted binding, if any.</summary>
        public int? SelectedIndex => Alternative.Finding.SelectedIndex;
        /// <summary>Gets ascending indexes of direct operands with remaining classified occurrences, including ignored-only tags.</summary>
        public ImmutableArray<int> ContributingOperandIndexes { get; }
        /// <summary>Gets whether this open OR participated in comparison. Covered, discarded and bound choices skip comparison.</summary>
        public bool ComparisonPerformed { get; }
        /// <summary>Gets whether at least two nonempty direct branch comparison sets differ.</summary>
        public bool HasDirectDifference { get; }
        /// <summary>Gets whether this open OR inherits a mixed choice from any contributing descendant.</summary>
        public bool HasInheritedMixing { get; }
        /// <summary>Gets whether this choice directly or indirectly mixes concern categories.</summary>
        public bool IsMixed => HasDirectDifference || HasInheritedMixing;
    }
    /// <summary>Review evidence for one admitted atomic source occurrence, including a complete WITH pair.</summary>
    public sealed class ComplianceReviewOccurrence {
        internal ComplianceReviewOccurrence(ComplianceAlternativeNode alternative, ComplianceReviewTermIdentity sourceTerm,
            ComplianceReviewTermIdentity? effectiveTerm, ComplianceReviewTermIdentity? aliasTarget, ComplianceReviewRewrite rewrite,
            ImmutableArray<ComplianceReviewRuleMatch> matches, ImmutableArray<string> categories, ComplianceReviewDisposition disposition,
            ComplianceReviewChoiceBranch? enclosingBranch, ComplianceReviewChoice? governingMixedChoice,
            ComplianceAlternativeNode? availableAncestor, ComplianceReviewChoiceBranch? discardedBranch) {
            Alternative = alternative;
            SourceTerm = sourceTerm;
            EffectiveTerm = effectiveTerm;
            AliasTarget = aliasTarget;
            Rewrite = rewrite;
            Matches = matches;
            Categories = categories;
            Disposition = disposition;
            EnclosingBranch = enclosingBranch;
            GoverningMixedChoice = governingMixedChoice;
            AvailableAncestor = availableAncestor;
            DiscardedBranch = discardedBranch;
        }
        /// <summary>Gets the original alternative, with its local availability and structural participation.</summary>
        public ComplianceAlternativeNode Alternative { get; }
        /// <summary>Gets the native finding for this atomic occurrence.</summary>
        public ComplianceFinding Finding => Alternative.Finding;
        /// <summary>Gets the original UTF-16 span, including any WITH clause.</summary>
        public SpdxSourceSpan Span => Finding.Span!.Value;
        /// <summary>Gets the original source spelling and spacing.</summary>
        public string Text => Finding.Operand!;
        /// <summary>Gets the structured source term in catalogue casing where known.</summary>
        public ComplianceReviewTermIdentity SourceTerm { get; }
        /// <summary>Gets the effective policy term, or null for an unknown base, reference or conflicting rewrite.</summary>
        public ComplianceReviewTermIdentity? EffectiveTerm { get; }
        /// <summary>Gets the configured alias target before carrying any source exception, if an alias applies.</summary>
        public ComplianceReviewTermIdentity? AliasTarget { get; }
        /// <summary>Gets the native alias evidence, when applicable.</summary>
        public ComplianceTermAlias? TermAlias => Finding.TermAlias;
        /// <summary>Gets the alias outcome independently of the native decision.</summary>
        public ComplianceReviewRewrite Rewrite { get; }
        /// <summary>Gets the display term in the effective form when available, otherwise in the canonical source form.</summary>
        public string DisplayTerm => (EffectiveTerm ?? SourceTerm).Text;
        /// <summary>Gets distinct rules in source left/exact order, then any additional target left/exact rules.</summary>
        public ImmutableArray<ComplianceReviewRuleMatch> Matches { get; }
        /// <summary>Gets distinct ordinal tags from all matched rules, including comparison exclusions and rejected target matches.</summary>
        public ImmutableArray<string> Categories { get; }
        /// <summary>Gets how this occurrence participates in residual review.</summary>
        public ComplianceReviewDisposition Disposition { get; }
        /// <summary>Gets the nearest enclosing OR and the operand containing this occurrence, if any.</summary>
        public ComplianceReviewChoiceBranch? EnclosingBranch { get; }
        /// <summary>Gets the outermost mixed choice governing this contributing occurrence, independently of grouping switches.</summary>
        public ComplianceReviewChoice? GoverningMixedChoice { get; }
        /// <summary>Gets the outermost available subtree on the retained path, possibly this occurrence, for
        /// <see cref="ComplianceReviewDisposition.CoveredByAvailableRoute"/>. Null for every other disposition.</summary>
        public ComplianceAlternativeNode? AvailableAncestor { get; }
        /// <summary>Gets the outermost enclosing operand discarded by an accepted selection for
        /// <see cref="ComplianceReviewDisposition.DiscardedBySelection"/>. Null for every other disposition.</summary>
        public ComplianceReviewChoiceBranch? DiscardedBranch { get; }
    }
    /// <summary>Kind of residual concern group.</summary>
    public enum ComplianceReviewGroupKind {
        /// <summary>Occurrences governed by mixed choices.</summary>
        MixedAlternatives,
        /// <summary>Classified pairs, including alias conflicts, outside emitted mixed groups.</summary>
        Exception,
        /// <summary>Occurrences grouped under one configured category ID.</summary>
        Category
    }
    /// <summary>One display term and all of its contributing source occurrences in this group.</summary>
    public sealed class ComplianceReviewTerm {
        internal ComplianceReviewTerm(string displayTerm, ImmutableArray<ComplianceReviewOccurrence> occurrences) {
            DisplayTerm = displayTerm;
            Occurrences = occurrences;
        }
        /// <summary>Gets the ordinal display key within the group.</summary>
        public string DisplayTerm { get; }
        /// <summary>Gets references to contributing occurrences in ascending source order.</summary>
        public ImmutableArray<ComplianceReviewOccurrence> Occurrences { get; }
    }
    /// <summary>A nonempty group of residual review terms.</summary>
    public sealed class ComplianceReviewGroup {
        internal ComplianceReviewGroup(ComplianceReviewGroupKind kind, string? categoryId, ImmutableArray<ComplianceReviewTerm> terms) {
            Kind = kind;
            CategoryId = categoryId;
            Terms = terms;
        }
        /// <summary>Gets the grouping kind.</summary>
        public ComplianceReviewGroupKind Kind { get; }
        /// <summary>Gets the exact configured ID for a category group, otherwise null.</summary>
        public string? CategoryId { get; }
        /// <summary>Gets distinct terms in ordinal display order.</summary>
        public ImmutableArray<ComplianceReviewTerm> Terms { get; }
    }
    /// <summary>The complete residual review of one expression, or the reasons review could not complete.</summary>
    public sealed class ComplianceReviewAnalysis {
        internal ComplianceReviewAnalysis(ComplianceAlternativeAnalysis alternatives, ComplianceReviewOptions options,
            ComplianceReviewStatus status, ImmutableArray<ComplianceReviewIssue> issues, ImmutableArray<ComplianceReviewOccurrence> occurrences,
            ImmutableArray<ComplianceReviewChoice> choices, ImmutableArray<ComplianceReviewGroup> groups) {
            Alternatives = alternatives;
            Options = options;
            Status = status;
            Issues = issues;
            Occurrences = occurrences;
            Choices = choices;
            Groups = groups;
        }
        /// <summary>Gets the original evaluation and route analysis.</summary>
        public ComplianceAlternativeAnalysis Alternatives { get; }
        /// <summary>Gets the validated options used by this query.</summary>
        public ComplianceReviewOptions Options { get; }
        /// <summary>Gets the completion status of this projection, independently of the policy decision.</summary>
        public ComplianceReviewStatus Status { get; }
        /// <summary>Gets known gaps that prevented the projection from completing.</summary>
        public ImmutableArray<ComplianceReviewIssue> Issues { get; }
        /// <summary>Gets all atomic source occurrences in source order on complete results, including covered, discarded and untagged ones.</summary>
        public ImmutableArray<ComplianceReviewOccurrence> Occurrences { get; }
        /// <summary>Gets choices in original source preorder on complete results, including choices that skipped comparison.</summary>
        public ImmutableArray<ComplianceReviewChoice> Choices { get; }
        /// <summary>Gets nonempty groups on complete results, ordered mixed, exception, then by ordinal category ID.</summary>
        public ImmutableArray<ComplianceReviewGroup> Groups { get; }
    }
}
