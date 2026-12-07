using System.Collections.Immutable;
using System.Threading;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    sealed class EvidenceDecision(EvidenceAnalysis analysis, CompliancePolicy policy, ComplianceContext context, CancellationToken token) {
        readonly ImmutableArray<LicenseEvidenceCause>.Builder causes = analysis.Causes.ToBuilder();
        LicenseEvidenceCause? presence;
        LicenseEvidenceCause? rejection;
        LicenseEvidenceCause? exhaustion;
        LicenseEvidenceCause? conflict;
        LicenseEvidenceCause? applicability;
        LicenseEvidenceCause? interpretation;
        internal static LicenseEvidenceEvaluation Project(EvidenceAnalysis analysis, CompliancePolicy policy, ComplianceContext context,
            CancellationToken token) {
            var decision = new EvidenceDecision(analysis, policy, context, token);
            return decision.Run();
        }
        LicenseEvidenceEvaluation Run() {
            CollectConclusionCauses();
            var additional = ImmutableArray.CreateBuilder<LicenseEvidenceResult>(analysis.AdditionalEvidence.Length);
            foreach(var source in analysis.AdditionalEvidence) {
                token.ThrowIfCancellationRequested();
                additional.Add(ProjectSource(source, required: false));
            }
            var primary = analysis.Primary;
            var concluded = analysis.ConclusionSource;
            var main = primary is null ? null : ProjectSource(primary, required: true);
            var partner = concluded is null ? null : ProjectSource(concluded, required: true);
            CollectBarriers();
            var (basis, baseCause) = AssessBase();
            var ordinaryBarrier = baseCause?.Finding.Decision is Deny or Invalid ? baseCause : null;
            var winner = presence ?? ordinaryBarrier ?? rejection ?? exhaustion ?? conflict ?? applicability ?? interpretation ?? baseCause;
            // Keep the ordinary base policy tree and action provenance when no overlay changes the finding.
            bool suppress = !analysis.Coverage.IsComplete || presence is not null || rejection is not null || conflict is not null ||
                applicability is not null || interpretation is not null;
            if(winner is null)
                winner = Add(primary, new(Unknown, FieldMissing));
            var effective = ProjectEffective(basis, baseCause, winner, suppress);
            token.ThrowIfCancellationRequested();
            return new(main, partner, additional.MoveToImmutable(), analysis.Conclusion, analysis.TrustMode,
                analysis.HasRequestedSelection, analysis.RequestedSelection, analysis.FixedWorkComplete ? basis : null, effective,
                causes.ToImmutable(), winner, analysis.Coverage);
        }
        void CollectConclusionCauses() {
            if(analysis.Conclusion is not { } pair)
                return;
            foreach(var cause in pair.Causes) {
                token.ThrowIfCancellationRequested();
                var source = cause.Source.Key == analysis.Primary?.Evidence.Key ? analysis.Primary : analysis.ConclusionSource;
                if(cause.ProhibitedTerm is not null || ReferenceEquals(source?.Ordinary?.Finding, cause.Finding) ||
                    cause.Finding.Reason == SelectionMismatch && analysis.BindingRejection is not null)
                    continue;
                var finding = EvidenceProcessing.AttributeDisagreement(cause.Finding, pair.Comparison);
                Add(source, finding);
            }
        }
        void CollectBarriers() {
            foreach(var cause in causes) {
                token.ThrowIfCancellationRequested();
                switch(cause.Finding.Reason) {
                    case ProhibitedPresence: presence = First(presence, cause); break;
                    case SelectionMismatch: rejection = First(rejection, cause); break;
                    case LimitExceeded:
                    case EvidenceSourceIncomplete:
                    case EvidenceAnalysisIncomplete: exhaustion = First(exhaustion, cause); break;
                    case SourceConflict: conflict = First(conflict, cause); break;
                    case EvidenceApplicabilityUnknown: applicability = First(applicability, cause); break;
                    case EvidenceUninterpreted: interpretation = First(interpretation, cause); break;
                }
            }
        }
        static LicenseEvidenceCause First(LicenseEvidenceCause? prior, LicenseEvidenceCause current) {
            return prior is null || (current.EvidenceIndex ?? int.MaxValue) < (prior.EvidenceIndex ?? int.MaxValue) ? current : prior;
        }
        static LicenseEvidenceCause? FirstIfPresent(LicenseEvidenceCause? prior, LicenseEvidenceCause? current) {
            return current is null ? prior : First(prior, current);
        }
        (ComplianceEvaluation?, LicenseEvidenceCause?) AssessBase() {
            var primary = analysis.Primary;
            var concluded = analysis.ConclusionSource;
            if(analysis.Conclusion is { } pair) {
                var cause = FindPairOutcome(pair);
                return (pair.EffectiveEvaluation, cause);
            }
            // Without a verified pair, either mandatory input can still independently establish a denial or invalidity.
            var declaration = analysis.SelectedPrimary ?? primary?.IndependentEvaluation;
            var declarationCause = analysis.SelectedPrimary is { } selected && !ReferenceEquals(selected, primary?.IndependentEvaluation)
                ? Add(primary, selected.Finding) : primary?.Ordinary ?? primary?.Concern;
            var related = concluded?.Ordinary;
            var fixedPresence = primary?.Presence ?? concluded?.Presence;
            var requiredInvalid = FirstIfPresent(WithDecision(declarationCause, related, Invalid), rejection);
            var decisive = fixedPresence ?? WithDecision(declarationCause, related, Deny) ?? requiredInvalid;
            if(decisive is null && primary?.Comparable is not null)
                decisive = concluded?.Concern;
            decisive ??= declarationCause;
            if(decisive is null)
                return (null, null);
            bool suppressed = fixedPresence is not null || rejection is not null || concluded?.Concern is not null ||
                decisive.Finding.Reason == EvidenceUninterpreted;
            if(ReferenceEquals(decisive, declarationCause) && declaration is not null) {
                if(suppressed && !declaration.AreActionsSuppressed)
                    declaration = declaration.WithProjection(declaration.Finding, declaration.EffectiveProfile, declaration.SourceKey, suppressActions: true);
                return (declaration, decisive);
            }
            var subject = decisive.EvidenceIndex == 1 ? concluded : primary;
            var finding = decisive.Finding;
            var subjectEvaluation = decisive.EvidenceIndex == 1 ? concluded?.IndependentEvaluation : declaration;
            if(decisive.ProhibitedTerm is not null && subjectEvaluation is not null)
                finding = finding with { Children = [subjectEvaluation.Finding] };
            else if(decisive.Finding.Reason == SelectionMismatch && declaration is not null)
                finding = ComplianceEngine.RejectSelection(declaration.Finding, null);
            return (CreateEvaluation(subject?.Evidence, finding, complete: true, suppressed), decisive);
        }
        LicenseEvidenceCause FindPairOutcome(ConclusionEvaluation pair) {
            var finding = pair.EffectiveFinding;
            if(finding.Finding.Reason == SelectionMismatch && analysis.BindingRejection is { } binding)
                return binding;
            var source = finding.Source.Key == analysis.Primary?.Evidence.Key ? analysis.Primary : analysis.ConclusionSource;
            var expected = EvidenceProcessing.AttributeDisagreement(finding.Finding with { Projection = null }, pair.Comparison);
            foreach(var cause in causes) {
                token.ThrowIfCancellationRequested();
                if(cause.EvidenceIndex == source?.Index && cause.ProhibitedTerm == finding.ProhibitedTerm &&
                    cause.Finding with { Projection = null } == expected)
                    return cause;
            }
            return Add(source, expected, finding.ProhibitedTerm);
        }
        static LicenseEvidenceCause? WithDecision(LicenseEvidenceCause? left, LicenseEvidenceCause? right, ComplianceDecision decision) {
            return left?.Finding.Decision == decision ? left : right?.Finding.Decision == decision ? right : null;
        }
        ComplianceEvaluation ProjectEffective(ComplianceEvaluation? basis, LicenseEvidenceCause? baseCause, LicenseEvidenceCause winner, bool suppress) {
            if(basis is not null && ReferenceEquals(baseCause, winner) && basis.Finding.Reason == winner.Finding.Reason) {
                if(basis.IsComplete == analysis.Coverage.IsComplete && (!suppress || basis.AreActionsSuppressed))
                    return basis;
                var projected = basis with { IsComplete = analysis.Coverage.IsComplete };
                return projected.WithProjection(basis.Finding, basis.EffectiveProfile, basis.SourceKey, suppressActions: true);
            }
            var source = winner.EvidenceKey is null ? null : FindSource(winner.EvidenceIndex);
            return CreateEvaluation(source?.Evidence, winner.Finding, analysis.Coverage.IsComplete, suppress);
        }
        EvidenceSourceAssessment? FindSource(int? index) {
            if(index == 0)
                return analysis.Primary;
            int fixedCount = analysis.HasConclusion ? 2 : 1;
            if(analysis.HasConclusion && index == 1)
                return analysis.ConclusionSource;
            if(index is int position && position >= fixedCount && position - fixedCount < analysis.AdditionalEvidence.Length)
                return analysis.AdditionalEvidence[position - fixedCount];
            return null;
        }
        LicenseEvidenceResult ProjectSource(EvidenceSourceAssessment source, bool required) {
            var evaluation = source.IndependentEvaluation;
            var status = GetStatus(source, required);
            if(evaluation is { IsComplete: true } && source.Comparable is not null && source.Presence is { } presence) {
                var finding = presence.Finding with { Children = [evaluation.Finding] };
                evaluation = evaluation.WithProjection(finding, evaluation.EffectiveProfile, source.Evidence.Key, suppressActions: true);
            }
            return new(source.Evidence, status, evaluation, source.IsPresenceCheckComplete, source.PrimaryMatch, source.ConclusionMatch);
        }
        static LicenseEvidenceStatus GetStatus(EvidenceSourceAssessment source, bool required) {
            if(!required && source.Evidence.Applicability == LicenseEvidenceApplicability.NotApplicable)
                return LicenseEvidenceStatus.NotApplicable;
            if(!required && source.Evidence.Applicability == LicenseEvidenceApplicability.Unknown)
                return LicenseEvidenceStatus.ApplicabilityUnknown;
            if(source.Evidence.Kind == LicenseEvidenceKind.Unavailable)
                return LicenseEvidenceStatus.Unavailable;
            if(source.Evidence.Kind == LicenseEvidenceKind.Uninterpreted)
                return LicenseEvidenceStatus.Uninterpreted;
            return source.IndependentEvaluation is { IsComplete: true } ? LicenseEvidenceStatus.Evaluated : LicenseEvidenceStatus.LimitExceeded;
        }
        ComplianceEvaluation CreateEvaluation(LicenseEvidence? evidence, ComplianceFinding finding, bool complete, bool suppress) {
            var evaluation = ComplianceEngine.Result(policy, context, evidence?.Text, finding, complete);
            return evaluation.WithProjection(finding, evaluation.EffectiveProfile, evidence?.Key, suppressActions: suppress);
        }
        LicenseEvidenceCause Add(EvidenceSourceAssessment? source, ComplianceFinding finding, string? prohibitedTerm = null) {
            var cause = new LicenseEvidenceCause(source?.Index, source?.Evidence.Key, finding, prohibitedTerm);
            causes.Add(cause);
            return cause;
        }
    }
}
