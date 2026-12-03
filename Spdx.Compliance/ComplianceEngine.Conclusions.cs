using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    public static partial class ComplianceEngine {
        /// <summary>Compares two original expressions without applying a policy.</summary>
        /// <remarks>Comparison preserves operand order and multiplicity, plus, exceptions and reference spelling.
        /// Redundant groups and associative grouping are ignored. Known identifiers are compared using the supplied
        /// registry. References require equal, nonempty document identities. Changed compounds require explicit replay
        /// if the declaration contains a potentially relevant OR. A supplied batch, including an empty one, disables inference.</remarks>
        /// <exception cref="ArgumentNullException">An expression source or the registry is null.</exception>
        /// <exception cref="ArgumentException">The two source keys are identical.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static ConclusionComparison CompareConclusion(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
            SpdxLicenseRegistry registry, ConclusionSelection? selection = null, CancellationToken cancellationToken = default) {
            CheckSources(declaration, conclusion);
            ArgumentNullException.ThrowIfNull(registry);
            cancellationToken.ThrowIfCancellationRequested();
            var binding = BindSelection(selection, declaration.Key, declaration.Expression.SourceText, declaration.Expression, false,
                cancellationToken);
            var comparer = new ConclusionComparer(declaration, conclusion, registry, cancellationToken);
            return comparer.Compare(selection, binding.Rejected, binding.Entries, true);
        }
        /// <summary>Compares both original expressions and evaluates their evidence under one distribution policy.</summary>
        /// <remarks>The sources specify their document scopes. The context supplies the profile, reference evidence and delivery.
        /// If supplied, context choices apply to the declaration. Supply only one of a source-bound selection, a context
        /// batch or a legacy context branch. Audit mode retains an inferred disagreement and exposes its replay separately.
        /// The effective profile's presence rules check both admitted expressions, including inactive alternatives.
        /// Resource limits leave unverified binding unavailable. A binding disproved independently of admission retains its
        /// rejection. Only an applicable ordinary finding or verified choice can provide a decisive route-level denial.</remarks>
        /// <exception cref="ArgumentNullException">An expression source or the policy is null.</exception>
        /// <exception cref="ArgumentException">The two source keys are identical.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The trust mode is unsupported.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static ConclusionEvaluation EvaluateConclusion(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
            CompliancePolicy policy, ComplianceContext? context = null, ConclusionTrustMode trustMode = ConclusionTrustMode.Audit,
            ConclusionSelection? selection = null, CancellationToken cancellationToken = default) {
            CheckSources(declaration, conclusion);
            ArgumentNullException.ThrowIfNull(policy);
            if(trustMode is not (ConclusionTrustMode.Audit or ConclusionTrustMode.AcceptUniqueSelection))
                throw new ArgumentOutOfRangeException(nameof(trustMode));
            cancellationToken.ThrowIfCancellationRequested();
            context ??= new();
            return EvaluateConclusionCore(declaration, conclusion, policy, context, trustMode, selection, cancellationToken);
        }
        internal static ConclusionEvaluation EvaluateConclusionCore(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
            CompliancePolicy policy, ComplianceContext context, ConclusionTrustMode trustMode, ConclusionSelection? selection,
            CancellationToken cancellationToken) {
            var evaluation = new ConclusionPolicyEvaluation(declaration, conclusion, policy, context, trustMode, cancellationToken);
            return evaluation.Run(selection);
        }
        static void CheckSources(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion) {
            ArgumentNullException.ThrowIfNull(declaration);
            ArgumentNullException.ThrowIfNull(conclusion);
            if(declaration.Key == conclusion.Key)
                throw new ArgumentException("The declaration and conclusion must have distinct source keys.", nameof(conclusion));
        }
        internal static SelectionBinding BindSelection(ConclusionSelection? selection, string? expectedKey, string? sourceText,
            SpdxParsedExpression? expression, bool unavailable, CancellationToken token) {
            if(selection is null)
                return default;
            if(expectedKey is not null && selection.SourceKey != expectedKey ||
                sourceText is not null && selection.Selections.SourceText != sourceText)
                return new(null, SelectionBindingStatus.Rejected);
            if(expression is null)
                return new(null, unavailable ? SelectionBindingStatus.Unavailable : SelectionBindingStatus.Rejected);
            var entries = selection.Selections.Bind(expression, token);
            return entries is null ? new(null, SelectionBindingStatus.Rejected) : new(entries, SelectionBindingStatus.Bound);
        }
    }
    enum SelectionBindingStatus { None, Bound, Unavailable, Rejected }
    readonly record struct SelectionBinding(Dictionary<(int Start, int Length), int>? Entries, SelectionBindingStatus Status) {
        internal bool Rejected => Status == SelectionBindingStatus.Rejected;
    }
    sealed class ConclusionPolicyEvaluation(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
        CompliancePolicy policy, ComplianceContext context, ConclusionTrustMode trustMode, CancellationToken token) {
        readonly ImmutableArray<ConclusionFinding>.Builder causes = ImmutableArray.CreateBuilder<ConclusionFinding>();
        internal ConclusionEvaluation Run(ConclusionSelection? requested) {
            var declaredLimit = SpdxExpressionParser.CheckLimits(declaration.Expression, policy.ParseOptions, token);
            var concludedLimit = SpdxExpressionParser.CheckLimits(conclusion.Expression, policy.ParseOptions, token);
            bool declaredAdmitted = declaredLimit is null;
            bool complete = declaredAdmitted && concludedLimit is null;
            var selection = GetSelection(requested, declaredAdmitted, out bool rejected);
            var binding = ComplianceEngine.BindSelection(selection, declaration.Key, declaration.Expression.SourceText,
                declaredAdmitted ? declaration.Expression : null, !declaredAdmitted, token);
            rejected |= binding.Rejected;
            var bound = rejected ? null : binding.Entries;
            var comparer = new ConclusionComparer(declaration, conclusion, SpdxLicenseRegistry.Default, token);
            var comparison = comparer.Compare(selection, rejected, bound, complete);
            var agreement = comparison.Relationship switch {
                ConclusionRelationship.NotCompared => ConclusionAgreement.NotCompared,
                ConclusionRelationship.Equivalent => ConclusionAgreement.OriginalExpressions,
                ConclusionRelationship.ExplicitSelection => ConclusionAgreement.SuppliedSelection,
                ConclusionRelationship.UniqueSelection when trustMode == ConclusionTrustMode.AcceptUniqueSelection => ConclusionAgreement.InferredSelection,
                _ => ConclusionAgreement.Unresolved
            };
            ComplianceEngine.TryProfile(policy, context, out var prohibited);
            var profile = policy.Rules.GetProfile(context.Profile);
            var declaredContext = ForSource(declaration, context.SelectedBranch);
            var concludedContext = ForSource(conclusion);
            var declared = EvaluateSource(declaration, declaredContext, declaredLimit, profile, bound);
            var concluded = EvaluateSource(conclusion, concludedContext, concludedLimit, profile, null);
            var declaredPresence = RecordPresence(declaration, declaredLimit, prohibited);
            var concludedPresence = RecordPresence(conclusion, concludedLimit, prohibited);
            ConclusionFinding? rejection = rejected
                ? Record(declaration, ComplianceEngine.RejectSelection(declared.Finding, declaredContext.SelectedBranch)) : null;
            var declaredEvaluation = ProjectSource(declared, declaration.Key, rejection?.Finding ?? declared.Finding,
                declaredPresence, declaredContext.SelectedBranch);
            var concludedEvaluation = ProjectSource(concluded, conclusion.Key, concluded.Finding, concludedPresence, null);
            var declaredCause = Record(declaration, declared.Finding);
            var concludedCause = Record(conclusion, concluded.Finding);
            var activeCause = declaredCause;
            ComplianceEvaluation? replay = null;
            if(comparison.InferredSelection is { } inferred) {
                // Structural proof remains available even when both routes have the same missing-profile result.
                replay = declaredEvaluation;
                if(profile is not null) {
                    var entries = inferred.Selections.Bind(declaration.Expression, token);
                    var inferredEvaluation = EvaluateSource(declaration, declaredContext, null, profile, entries);
                    replay = ProjectSource(inferredEvaluation, declaration.Key, inferredEvaluation.Finding, declaredPresence, null);
                    if(agreement == ConclusionAgreement.InferredSelection)
                        activeCause = Record(declaration, inferredEvaluation.Finding);
                }
            }
            else if(profile is not null && bound is { Count: > 0 } && agreement != ConclusionAgreement.SuppliedSelection) {
                // An unverified replay cannot turn a discarded route into a mandatory policy finding.
                var active = EvaluateSource(declaration, declaredContext, declaredLimit, profile, null);
                activeCause = Record(declaration, active.Finding);
            }
            var exhausted = declaredLimit is not null ? declaredCause : concludedLimit is not null ? concludedCause : null;
            if(profile is null && !declaredAdmitted)
                Record(declaration, new(Review, ProfileUnconfigured));
            ConclusionFinding? conflict = null;
            if(agreement == ConclusionAgreement.Unresolved && (!rejected || complete && comparison.OriginalMatch != ConclusionOriginalMatch.Equal)) {
                var finding = new ComplianceFinding(Review, SourceConflict) { Span = conclusion.Expression.Root.Span };
                conflict = Record(conclusion, finding);
            }
            var inputs = new DecisionInputs(Fact(activeCause)!) {
                Related = Fact(concludedCause),
                UseRelatedOutcome = true,
                Presence = Fact(declaredPresence ?? concludedPresence),
                Rejection = Fact(rejection),
                Exhaustion = Fact(exhausted),
                Conflict = Fact(conflict)
            };
            var resolution = DecisionResolution.Resolve(inputs);
            token.ThrowIfCancellationRequested();
            return new(comparison, trustMode, agreement, declaredEvaluation, concludedEvaluation, replay,
                causes.ToImmutable(), inputs, resolution);
        }
        ConclusionSelection? GetSelection(ConclusionSelection? requested, bool admitted, out bool rejected) {
            bool hasBatch = context.OrSelections is not null;
            bool hasBranch = context.SelectedBranch is not null;
            rejected = (requested is not null && (hasBatch || hasBranch)) || (hasBatch && hasBranch);
            if(requested is not null)
                return requested;
            if(context.OrSelections is { } batch)
                return new(declaration.Key, batch);
            if(!admitted || context.SelectedBranch is not { } text)
                return null;
            if(OrSelectionSet.FindLegacyChoice(declaration.Expression, text, token) is { } choice)
                return new(declaration.Key, new(declaration.Expression.SourceText, [choice], token));
            rejected = true;
            return null;
        }
        ComplianceContext ForSource(ComplianceExpressionSource source, string? legacyBranch = null) {
            return new() {
                Profile = context.Profile,
                Document = source.Document,
                References = context.References,
                Delivery = context.Delivery,
                Ownership = context.Ownership,
                SelectedBranch = legacyBranch
            };
        }
        ComplianceEvaluation EvaluateSource(ComplianceExpressionSource source, ComplianceContext sourceContext, SpdxDiagnostic? limit,
            PolicyProfile? profile, Dictionary<(int Start, int Length), int>? bound) {
            ComplianceFinding finding;
            if(limit is not null)
                finding = Limit(limit);
            else if(profile is null)
                finding = new(Review, ProfileUnconfigured);
            else {
                var evaluator = new ExpressionEvaluation(policy, profile, sourceContext, source.Expression, token);
                finding = evaluator.RunBound(bound);
            }
            return ComplianceEngine.Result(policy, sourceContext, source.Expression.SourceText, finding, limit is null);
        }
        static ComplianceFinding Limit(SpdxDiagnostic diagnostic) {
            return new(Unknown, LimitExceeded) { Diagnostics = [diagnostic] };
        }
        ConclusionFinding? RecordPresence(ComplianceExpressionSource source, SpdxDiagnostic? limit, PolicyPresence prohibited) {
            if(limit is not null)
                return null;
            ConclusionFinding? first = null;
            foreach(var (finding, term) in ExpressionEvaluation.FindPresence(source.Expression, policy, prohibited, token)) {
                var cause = Record(source, finding, term);
                first ??= cause;
            }
            return first;
        }
        static ComplianceEvaluation ProjectSource(ComplianceEvaluation evaluation, string key, ComplianceFinding finding,
            ConclusionFinding? presence, string? legacyBranch) {
            var actions = new DecisionFact(key, finding, evaluation.SourceText);
            if(presence is not null)
                finding = presence.Finding with { Children = [finding], Selection = legacyBranch };
            return evaluation.WithProjection(finding, evaluation.EffectiveProfile, key, presence is null ? actions : null);
        }
        ConclusionFinding Record(ComplianceExpressionSource source, ComplianceFinding finding, string? prohibitedTerm = null) {
            var cause = new ConclusionFinding(source, finding, prohibitedTerm);
            causes.Add(cause);
            return cause;
        }
        static DecisionFact? Fact(ConclusionFinding? cause) {
            return cause is null ? null : DecisionFact.From(cause.Source.Key, cause.Finding, cause.Source.Expression.SourceText,
                cause.ProhibitedTerm);
        }
    }
}
