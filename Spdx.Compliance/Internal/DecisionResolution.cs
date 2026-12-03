using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    sealed record DecisionFact(string Key, ComplianceFinding Finding, string? SourceText = null, string? ProhibitedTerm = null) {
        internal static DecisionFact From(string key, ComplianceEvaluation evaluation) {
            return From(key, evaluation.Finding, evaluation.SourceText);
        }
        internal static DecisionFact From(string key, ComplianceFinding finding, string? sourceText, string? prohibitedTerm = null) {
            // Policy facts compare on their evidence. Source and projection metadata are attached when publishing the result.
            if(finding.Projection is not null)
                finding = finding with { Projection = null };
            return new(key, finding, sourceText, prohibitedTerm);
        }
    }
    sealed record DecisionInputs(DecisionFact Primary) {
        internal DecisionFact? Related { get; init; }
        internal bool UseRelatedOutcome { get; init; }
        internal DecisionFact? Presence { get; init; }
        internal DecisionFact? Rejection { get; init; }
        internal DecisionFact? Exhaustion { get; init; }
        internal DecisionFact? Conflict { get; init; }
        internal DecisionFact? CorrectionFailure { get; init; }
        internal DecisionFact? PendingCorrection { get; init; }
    }
    readonly record struct DecisionResolution(DecisionFact Effective, DecisionFact Tree, DecisionFact Actions,
        bool IsComplete, bool SuppressActions) {
        internal static DecisionResolution Resolve(DecisionInputs input) {
            var primary = input.Primary;
            var related = input.Related;
            var ordinary = input.UseRelatedOutcome && related is not null &&
                Rank(related.Finding.Decision) > Rank(primary.Finding.Decision) ? related : primary;
            var effective = input.Presence ?? FindDecision(primary, related, Deny) ?? FindDecision(primary, related, Invalid) ??
                input.Rejection ?? input.Exhaustion ?? input.Conflict ?? ordinary;
            var tree = effective.SourceText is not null ? effective : ordinary;
            if(input.Conflict is { Finding.ConflictingObservations.IsEmpty: false } conflict) {
                var finding = effective.Finding with { ConflictingObservations = conflict.Finding.ConflictingObservations };
                effective = effective with { Finding = finding };
            }
            if(input.CorrectionFailure is { } failure && effective.Finding.Decision is not (Deny or Invalid) &&
                effective.Finding.Reason != LimitExceeded)
                effective = Wrap(failure, effective);
            else if(input.PendingCorrection is { } pending && ReferenceEquals(effective, primary)) {
                effective = Wrap(pending, effective);
                primary = effective;
            }
            bool suppress = input.Presence is not null || input.Rejection is not null || input.Exhaustion is not null ||
                input.Conflict is not null || input.CorrectionFailure is not null || effective.Finding.Decision is Invalid or Unknown;
            return new(effective, tree, primary, input.Exhaustion is null, suppress);
        }
        internal static DecisionResolution ResolveLegacy(DecisionFact primary, DecisionFact? conflict, bool complete,
            DecisionFact? correctionFailure, DecisionFact? pendingCorrection, bool preserveLegacyActions) {
            // The original report wraps ordinary conflicts, and observation limits replace only a remaining Allow.
            var effective = primary;
            if(conflict is not null) {
                effective = primary.Finding.Decision is Deny or Invalid
                    ? primary with { Finding = primary.Finding with { ConflictingObservations = conflict.Finding.ConflictingObservations } }
                    : Wrap(conflict, primary);
            }
            if(!complete && effective.Finding.Decision == Allow)
                effective = Wrap(new(primary.Key, new(Unknown, LimitExceeded)), effective);
            if(correctionFailure is not null && effective.Finding.Decision is not (Deny or Invalid))
                effective = Wrap(correctionFailure, effective);
            else if(pendingCorrection is not null && ReferenceEquals(effective, primary))
                effective = Wrap(pendingCorrection, effective);
            return new(effective, primary, effective, complete, correctionFailure is not null && !preserveLegacyActions);
        }
        internal ComplianceEvaluation Project(ComplianceEvaluation basis) {
            var evaluation = basis with {
                SourceText = Tree.SourceText,
                IsComplete = IsComplete
            };
            return evaluation.WithProjection(Effective.Finding, basis.EffectiveProfile, Tree.SourceText is null ? null : Tree.Key,
                SuppressActions ? null : Actions, SuppressActions);
        }
        static DecisionFact? FindDecision(DecisionFact primary, DecisionFact? related, ComplianceDecision decision) {
            return primary.Finding.Decision == decision ? primary : related?.Finding.Decision == decision ? related : null;
        }
        static DecisionFact Wrap(DecisionFact wrapper, DecisionFact prior) {
            return wrapper with { Finding = wrapper.Finding with { Children = [prior.Finding] } };
        }
        static int Rank(ComplianceDecision decision) {
            return decision switch {
                Review => 4,
                Unknown => 3,
                Conditional => 2,
                _ => 1
            };
        }
    }
}
