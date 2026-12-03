using System;
using System.Collections.Immutable;
using System.Threading;

namespace Spdx.Compliance {
    /// <summary>How the caller interprets a uniquely reconstructible conclusion.</summary>
    public enum ConclusionTrustMode {
        /// <summary>Keep the disagreement open and expose any inferred replay for inspection.</summary>
        Audit,
        /// <summary>Accept a unique inferred route as the caller's recorded choice, subject to policy.</summary>
        AcceptUniqueSelection
    }
    /// <summary>Whether the two sources agree for the effective policy evaluation.</summary>
    public enum ConclusionAgreement {
        /// <summary>Required work did not finish.</summary>
        NotCompared,
        /// <summary>The original expressions agree without inferring choices.</summary>
        OriginalExpressions,
        /// <summary>A supplied source-bound selection verifies the residual.</summary>
        SuppliedSelection,
        /// <summary>The caller opted to accept a uniquely inferred route.</summary>
        InferredSelection,
        /// <summary>The disagreement remains open.</summary>
        Unresolved
    }
    /// <summary>A policy finding in the coordinates of a particular original source.</summary>
    /// <param name="Source">The occurrence containing the finding.</param>
    /// <param name="Finding">The policy finding, with original spans when available.</param>
    /// <param name="ProhibitedTerm">The exact presence rule when the finding is a presence hit.</param>
    public sealed record ConclusionFinding(ComplianceExpressionSource Source, ComplianceFinding Finding, string? ProhibitedTerm = null);
    /// <summary>Independent evaluations, historical agreement and the resulting distribution decision.</summary>
    public sealed class ConclusionEvaluation {
        internal ConclusionEvaluation(ConclusionComparison comparison, ConclusionTrustMode trustMode, ConclusionAgreement agreement,
            ComplianceEvaluation declarationEvaluation, ComplianceEvaluation concludedEvaluation, ComplianceEvaluation? replayEvaluation,
            ImmutableArray<ConclusionFinding> causes, DecisionInputs inputs, DecisionResolution resolution) {
            Comparison = comparison;
            TrustMode = trustMode;
            Agreement = agreement;
            DeclarationEvaluation = declarationEvaluation;
            ConcludedEvaluation = concludedEvaluation;
            ReplayEvaluation = replayEvaluation;
            Causes = causes;
            Inputs = inputs;
            EffectiveEvaluation = resolution.Project(declarationEvaluation);
            var winner = resolution.Effective;
            var source = winner.Key == comparison.Declaration.Key ? comparison.Declaration : comparison.Conclusion;
            EffectiveFinding = new(source, EffectiveEvaluation.Finding, winner.ProhibitedTerm);
        }
        /// <summary>Gets both original expression sources, their structural relationship and available replay evidence.</summary>
        public ConclusionComparison Comparison { get; }
        /// <summary>Gets the interpretation chosen by the caller.</summary>
        public ConclusionTrustMode TrustMode { get; }
        /// <summary>Gets the kind of agreement used by the effective assessment, independently of distribution permission.</summary>
        public ConclusionAgreement Agreement { get; }
        /// <summary>Gets the ordinary declaration evaluation using any supplied choice and the declaration's own scope.</summary>
        public ComplianceEvaluation DeclarationEvaluation { get; }
        /// <summary>Gets the independent evaluation of the conclusion under its own scope.</summary>
        public ComplianceEvaluation ConcludedEvaluation { get; }
        /// <summary>Gets the declaration evaluated using a uniquely inferred route, including in audit mode.</summary>
        public ComplianceEvaluation? ReplayEvaluation { get; }
        /// <summary>Gets the decisive finding and its original source. See <see cref="Causes"/> for other evidence.</summary>
        public ConclusionFinding EffectiveFinding { get; }
        /// <summary>Gets the combined policy evaluation with the decisive finding, source, completeness and action projection.</summary>
        public ComplianceEvaluation EffectiveEvaluation { get; }
        /// <summary>Gets findings from both inputs, including every known presence hit, unaccepted disagreement and
        /// distinct replay evidence. When an original evaluation and replay share a result such as an unconfigured
        /// profile, the shared finding appears once for that source. An audit-only replay is available separately on
        /// <see cref="ReplayEvaluation"/>.</summary>
        public ImmutableArray<ConclusionFinding> Causes { get; }
        /// <summary>Gets whether both required inputs were processed within the applicable limits.</summary>
        public bool IsComplete => EffectiveEvaluation.IsComplete;
        internal DecisionInputs Inputs { get; }
        /// <summary>Creates an aggregate input containing the effective evaluation and this full conclusion result.
        /// The occurrence key identifies the sample in the aggregate and is independent of the two expression source keys.</summary>
        /// <exception cref="ArgumentException">The occurrence key is empty or consists only of white space.</exception>
        /// <exception cref="ArgumentNullException">The occurrence key is null.</exception>
        public ComplianceEvaluationOccurrence ToOccurrence(string source) {
            ArgumentException.ThrowIfNullOrWhiteSpace(source);
            return new(source, EffectiveEvaluation, conclusion: this);
        }
        /// <summary>Projects effective actions and branch conditions in <see cref="ConclusionComparison.Declaration"/>
        /// coordinates. A presence denial, rejected binding, unresolved comparison or incomplete work suppresses advice.</summary>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceActionSummary GetActionSummary(CancellationToken cancellationToken = default) {
            return EffectiveEvaluation.GetActionSummary(cancellationToken);
        }
    }
}
