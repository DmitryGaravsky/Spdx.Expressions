using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    sealed record EvidenceAnalysis(EvidenceSourceAssessment? Primary, EvidenceSourceAssessment? ConclusionSource,
        ImmutableArray<EvidenceSourceAssessment> AdditionalEvidence, ConclusionEvaluation? Conclusion, ComplianceEvaluation? SelectedPrimary,
        ConclusionTrustMode TrustMode, bool HasRequestedSelection, ConclusionSelection? RequestedSelection, ImmutableArray<LicenseEvidenceCause> Causes,
        LicenseEvidenceCoverage Coverage, bool HasConclusion, bool FixedWorkComplete, LicenseEvidenceCause? BindingRejection);
    sealed record EvidenceSourceAssessment(int Index, LicenseEvidence Evidence) {
        internal SpdxParsedExpression? Comparable { get; set; }
        internal ComplianceEvaluation? IndependentEvaluation { get; set; }
        internal bool IsPresenceCheckComplete { get; set; }
        internal LicenseEvidenceCause? Presence { get; set; }
        internal LicenseEvidenceCause? Ordinary { get; set; }
        internal LicenseEvidenceCause? Concern { get; set; }
        internal ConclusionOriginalMatch PrimaryMatch { get; set; }
        internal ConclusionOriginalMatch ConclusionMatch { get; set; }
    }
    sealed class EvidenceProcessing(CompliancePolicy policy, ComplianceContext context, ComplianceLimits limits, CancellationToken token) {
        readonly EvidenceBudget budget = new(limits);
        readonly HashSet<string> keys = new(StringComparer.Ordinal);
        readonly ImmutableArray<EvidenceSourceAssessment>.Builder additional = ImmutableArray.CreateBuilder<EvidenceSourceAssessment>();
        readonly ImmutableArray<LicenseEvidenceCause>.Builder causes = ImmutableArray.CreateBuilder<LicenseEvidenceCause>();
        readonly PolicyProfile? profile = policy.Rules.GetProfile(context.Profile);
        readonly PolicyPresence prohibited = new(policy.Rules.GlobalProhibitions,
            policy.Rules.GetProfile(context.Profile)?.Prohibitions ?? PolicyPresence.Empty.Local);
        EvidenceSourceAssessment? primary;
        EvidenceSourceAssessment? concluded;
        ConclusionEvaluation? conclusion;
        ComplianceEvaluation? selectedPrimary;
        ConclusionSelection? selection;
        bool selectionAdmitted = true;
        LicenseEvidenceCause? bindingRejection;
        bool sourceComplete;
        bool profileReported;
        bool enumerationComplete;
        bool evaluationComplete = true;
        bool comparisonComplete = true;
        bool stopped;
        bool projectionStopped;
        bool fixedComparisonRequested;
        int? firstSkipped;
        internal static EvidenceAnalysis Evaluate(LicenseEvidence primary, CompliancePolicy policy,
            IEnumerable<LicenseEvidence>? additionalEvidence = null, LicenseEvidenceOptions? options = null,
            ComplianceContext? context = null, ComplianceLimits? limits = null, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(primary);
            ArgumentNullException.ThrowIfNull(policy);
            cancellationToken.ThrowIfCancellationRequested();
            options ??= new();
            context ??= new();
            limits ??= new();
            limits.ValidateEvidence();
            const string primaryMessage = "The primary evidence must be applicable and must have a declared or unspecified role when paired with a conclusion.";
            const string contextMessage = "Supply the document scope on the evidence and any choice through the evidence options.";
            if(primary.Applicability == LicenseEvidenceApplicability.NotApplicable ||
                options.Conclusion is not null && primary.Role is not (LicenseEvidenceRole.Declared or LicenseEvidenceRole.Unspecified))
                throw new ArgumentException(primaryMessage, nameof(primary));
            if(context.Document is not null || context.SelectedBranch is not null || context.OrSelections is not null)
                throw new ArgumentException(contextMessage, nameof(context));
            var processing = new EvidenceProcessing(policy, context, limits, cancellationToken);
            return processing.Run(primary, options, additionalEvidence);
        }
        EvidenceAnalysis Run(LicenseEvidence input, LicenseEvidenceOptions options, IEnumerable<LicenseEvidence>? additionalEvidence) {
            sourceComplete = options.IsSourceComplete;
            enumerationComplete = additionalEvidence is null;
            var requestedConclusion = options.Conclusion;
            bool hasSelection = options.Selection is not null;
            fixedComparisonRequested = requestedConclusion is not null || hasSelection;
            int fixedCount = requestedConclusion is null ? 1 : 2;
            primary = Admit(input, 0, required: true);
            if(requestedConclusion is not null)
                concluded = Admit(requestedConclusion, 1, required: true);
            if(options.Selection is { } requested)
                AdmitSelection(requested);
            RecordInputCoverage(options);
            RecordKnownMismatchedSelection();
            // Check presence on both fixed sources before expanding either policy tree.
            var declarationAdmission = Prepare(primary, required: true);
            var conclusionAdmission = Prepare(concluded, required: true);
            stopped |= projectionStopped;
            Assess(primary, declarationAdmission);
            Assess(concluded, conclusionAdmission);
            if(!stopped && primary?.Comparable is not null &&
                concluded is { Comparable: null, IndependentEvaluation: { IsComplete: true } evaluation })
                RecordConcern(concluded, EvidenceUninterpreted, evaluation.Finding.Span);
            if(!stopped && selectionAdmitted)
                AssessChoice(requestedConclusion is not null, options.TrustMode);
            bool hasConclusion = requestedConclusion is not null;
            bool fixedWorkComplete = evaluationComplete && comparisonComplete &&
                primary is { IsPresenceCheckComplete: true } &&
                (!hasConclusion || concluded is { IsPresenceCheckComplete: true });
            int next = fixedCount;
            if(!stopped && additionalEvidence is not null)
                next = ReadAdditional(additionalEvidence, fixedCount);
            token.ThrowIfCancellationRequested();
            if(!enumerationComplete) {
                evaluationComplete = false;
                comparisonComplete = false;
            }
            if(profile is null && !profileReported)
                AddCause(null, new(Review, ProfileUnconfigured));
            int processed = additional.Count + (primary is null ? 0 : 1) + (concluded is null ? 0 : 1);
            var coverage = new LicenseEvidenceCoverage(sourceComplete, options.IsInputAnalysisComplete, enumerationComplete,
                evaluationComplete, comparisonComplete, processed, enumerationComplete ? next : null, firstSkipped);
            return new(primary, concluded, additional.ToImmutable(), conclusion, selectedPrimary, options.TrustMode, hasSelection, selection,
                causes.ToImmutable(), coverage, hasConclusion, fixedWorkComplete, bindingRejection);
        }
        void RecordInputCoverage(LicenseEvidenceOptions options) {
            int count = (options.IsSourceComplete ? 0 : 1) + (options.IsInputAnalysisComplete ? 0 : 1) + (profile is null ? 1 : 0);
            try {
                budget.TakeWork(count);
            }
            catch(EvidenceLimitException error) {
                AddLimit(error, null, null);
                stopped = true;
                evaluationComplete = false;
                comparisonComplete &= !fixedComparisonRequested;
            }
            // These two caller assertions are already known even when no work remains.
            if(!options.IsSourceComplete)
                AddCause(null, new(Unknown, EvidenceSourceIncomplete));
            if(!options.IsInputAnalysisComplete)
                AddCause(null, new(Unknown, EvidenceAnalysisIncomplete));
        }
        EvidenceSourceAssessment? Admit(LicenseEvidence evidence, int index, bool required) {
            token.ThrowIfCancellationRequested();
            try {
                budget.Admit(evidence);
                // Reserve the source result and its ordinary diagnostic before storing the source.
                budget.TakeWork(2);
            }
            catch(EvidenceLimitException error) {
                Skip(error, index);
                return null;
            }
            const string message = "Each supplied evidence occurrence must have a unique ordinal key.";
            if(!keys.Add(evidence.Key))
                throw new ArgumentException(message, nameof(evidence));
            var source = new EvidenceSourceAssessment(index, evidence);
            if(evidence.Kind == LicenseEvidenceKind.Unavailable && (required || evidence.Applicability == LicenseEvidenceApplicability.Applicable)) {
                sourceComplete = false;
                AddCause(source, new(Unknown, EvidenceSourceIncomplete));
            }
            return source;
        }
        void AdmitSelection(ConclusionSelection requested) {
            try {
                budget.Admit(requested);
                budget.TakeWork();
                selection = requested;
            }
            catch(EvidenceLimitException error) {
                string? key = primary?.Evidence.Key;
                AddLimit(error, 0, requested.SourceKey == key ? key : null);
                selectionAdmitted = false;
                comparisonComplete = false;
                if(error.Limit.Kind == LicenseEvidenceLimitKind.EvaluationWork) {
                    stopped = true;
                    evaluationComplete = false;
                }
            }
        }
        void RecordKnownMismatchedSelection() {
            if(selection is { } requested && primary is { } source &&
                (source.Evidence.Key != requested.SourceKey || source.Evidence.Text is { } text && text != requested.Selections.SourceText))
                RecordRejectedSelection();
        }
        void RecordRejectedSelection() {
            if(bindingRejection is not null)
                return;
            bindingRejection = AddCause(primary, new(Invalid, SelectionMismatch));
        }
        int ReadAdditional(IEnumerable<LicenseEvidence> input, int index) {
            using(var enumerator = input.GetEnumerator()) {
                while(!stopped) {
                    token.ThrowIfCancellationRequested();
                    bool exists = enumerator.MoveNext();
                    token.ThrowIfCancellationRequested();
                    if(!exists) {
                        enumerationComplete = true;
                        break;
                    }
                    // One lookahead detects N+1 entries without reading the next Current.
                    try {
                        budget.CheckNextEntry();
                    }
                    catch(EvidenceLimitException error) {
                        Skip(error, index);
                        break;
                    }
                    var evidence = enumerator.Current;
                    ArgumentNullException.ThrowIfNull(evidence);
                    var current = Admit(evidence, index, required: false);
                    if(current is null)
                        break;
                    additional.Add(current);
                    index++;
                    var admission = Prepare(current, required: false);
                    stopped |= projectionStopped;
                    Assess(current, admission);
                    if(!stopped)
                        CompareAdditional(current);
                }
            }
            return index;
        }
        FieldAdmission Prepare(EvidenceSourceAssessment? source, bool required) {
            if(stopped || source is null)
                return default;
            var evidence = source.Evidence;
            if(!required && evidence.Applicability != LicenseEvidenceApplicability.Applicable) {
                if(evidence.Applicability == LicenseEvidenceApplicability.Unknown)
                    source.Concern = AddCause(source, new(Review, EvidenceApplicabilityUnknown));
                return default;
            }
            try {
                var admission = ReadField(source);
                if(admission.Syntax is { } syntax) {
                    foreach(var (finding, term, rewrite, original) in ExpressionEvaluation.FindPresenceFacts(syntax, policy, prohibited, token, budget))
                        RecordPresence(source, syntax, finding, term, rewrite, original);
                    source.IsPresenceCheckComplete = true;
                }
                else
                    source.IsPresenceCheckComplete = admission.Failure?.IsComplete != false && evidence.Kind != LicenseEvidenceKind.Unavailable;
                return admission;
            }
            catch(EvidenceLimitException error) {
                StopEvaluation(error, source);
                return default;
            }
        }
        void RecordPresence(EvidenceSourceAssessment source, SpdxParsedExpression syntax, ComplianceFinding finding, string term,
            TermRewrite rewrite, SpdxExpressionNode original) {
            try {
                budget.TakeWork(span: original.Span);
            }
            catch(EvidenceLimitException) {
                // Keep the established match when its cause is the first result that no longer fits.
                RememberPresence(source, finding with { Span = original.Span, Kind = original.Kind }, term);
                throw;
            }
            var projected = finding;
            if(!projectionStopped) {
                try {
                    projected = finding with { TermAlias = rewrite.Evidence(budget, original.Span) };
                    projected = ExpressionEvaluation.WithOperand(projected, syntax.SourceText, original.Span, original.Kind, token, budget);
                    RememberPresence(source, projected, term);
                    return;
                }
                catch(EvidenceLimitException error) {
                    // Keep the established term and scan the other fixed source after optional match text exhausts its budget.
                    RememberPresence(source, projected with { Span = original.Span, Kind = original.Kind }, term);
                    AddLimit(error, source.Index, source.Evidence.Key);
                    projectionStopped = true;
                    evaluationComplete = false;
                    comparisonComplete &= !fixedComparisonRequested;
                    return;
                }
            }
            RememberPresence(source, projected with { Span = original.Span, Kind = original.Kind }, term);
        }
        void RememberPresence(EvidenceSourceAssessment source, ComplianceFinding finding, string term) {
            var cause = AddCause(source, finding, term);
            source.Presence ??= cause;
        }
        FieldAdmission ReadField(EvidenceSourceAssessment source) {
            var evidence = source.Evidence;
            var scope = ForSource(evidence);
            budget.TakeWork();
            if(evidence.Kind == LicenseEvidenceKind.Unavailable)
                return default;
            if(evidence.Kind == LicenseEvidenceKind.Uninterpreted) {
                source.Concern = AddCause(source, new(Review, EvidenceUninterpreted));
                return default;
            }
            if(evidence.ParsedExpression is { } parsed) {
                var failure = ComplianceEngine.CheckParsedAdmission(parsed, policy, token);
                if(failure is null) {
                    source.Comparable = parsed;
                    return new(parsed, null);
                }
                var evaluation = ComplianceEngine.Result(policy, scope, evidence.Text, failure, complete: false);
                CompleteEvaluation(source, evaluation);
                return new(null, evaluation);
            }
            bool idSlot = evidence.Kind == LicenseEvidenceKind.Identifier;
            var field = SpdxLicenseFieldReader.Read(evidence.Text, policy.ParseOptions, token);
            source.Comparable = ComplianceEngine.AdmittedFieldExpression(field, idSlot);
            if(source.Comparable is not null)
                return new(source.Comparable, null);
            // A completely parsed wrong ID slot can provide presence facts, but cannot verify agreement.
            var rejected = ComplianceEngine.EvaluateReadField(field, policy, scope, prohibited, idSlot, token);
            CompleteEvaluation(source, rejected);
            return new(field.Expression, rejected);
        }
        void Assess(EvidenceSourceAssessment? source, FieldAdmission admission) {
            if(stopped || source is null || admission is not { Syntax: { } syntax, Failure: null })
                return;
            try {
                var ordinary = EvaluateAdmitted(source.Evidence, syntax, null);
                CompleteEvaluation(source, ordinary);
            }
            catch(EvidenceLimitException error) {
                StopEvaluation(error, source);
            }
        }
        void CompleteEvaluation(EvidenceSourceAssessment source, ComplianceEvaluation evaluation) {
            var projected = evaluation.WithProjection(evaluation.Finding, evaluation.EffectiveProfile, source.Evidence.Key);
            source.IndependentEvaluation = projected;
            source.Ordinary = AddCause(source, projected.Finding);
            if(!projected.IsComplete) {
                evaluationComplete = false;
                if(fixedComparisonRequested || source != primary && source != concluded && primary?.Comparable is not null)
                    comparisonComplete = false;
            }
        }
        ComplianceEvaluation EvaluateAdmitted(LicenseEvidence evidence, SpdxParsedExpression syntax,
            Dictionary<(int Start, int Length), int>? bound) {
            var scope = ForSource(evidence);
            if(profile is null)
                return ComplianceEngine.Result(policy, scope, syntax.SourceText, ComplianceEngine.UnconfiguredProfile(scope));
            return ComplianceEngine.EvaluateBoundExpression(syntax, policy, profile, scope, bound, token, budget);
        }
        ComplianceContext ForSource(LicenseEvidence evidence) {
            return new() {
                Profile = context.Profile,
                References = context.References,
                Delivery = context.Delivery,
                Ownership = context.Ownership,
                Document = evidence.Document
            };
        }
        void AssessChoice(bool hasConclusion, ConclusionTrustMode trustMode) {
            try {
                var binding = BindPrimarySelection();
                if(primary is { Comparable: { } declaration, IndependentEvaluation: { } declared } &&
                    concluded is { Comparable: { } expression, IndependentEvaluation: { } ordinary }) {
                    var left = new ComplianceExpressionSource(primary.Evidence.Key, declaration, primary.Evidence.Document);
                    var right = new ComplianceExpressionSource(concluded.Evidence.Key, expression, concluded.Evidence.Document);
                    budget.TakeWork(causes.Count);
                    var evaluation = new ConclusionPolicyEvaluation(left, right, policy, context, trustMode, token, budget);
                    try {
                        conclusion = evaluation.Run(selection, declared, ordinary, PairPresence(left, right), binding);
                    }
                    finally {
                        if(evaluation.CompletedComparison is { } compared) {
                            concluded.PrimaryMatch = compared.OriginalMatch;
                            if(conclusion is null) {
                                // Structural disagreement survives an interruption in materializing the pair or replay.
                                var agreement = ConclusionPolicyEvaluation.GetAgreement(compared, trustMode);
                                var disagreement = ConclusionPolicyEvaluation.GetDisagreement(compared, agreement, binding.Rejected, complete: true);
                                if(disagreement is not null)
                                    AddCause(concluded, AttributeDisagreement(disagreement, compared));
                            }
                        }
                    }
                }
                else if(!hasConclusion && binding.Entries is { } entries && primary is { Comparable: { } syntax }) {
                    if(entries.Count == 0)
                        selectedPrimary = primary.IndependentEvaluation;
                    else {
                        budget.TakeWork();
                        var evaluated = EvaluateAdmitted(primary.Evidence, syntax, entries);
                        selectedPrimary = evaluated.WithProjection(evaluated.Finding, evaluated.EffectiveProfile, primary.Evidence.Key);
                    }
                }
            }
            catch(EvidenceLimitException error) {
                var source = error.SourceKey == primary?.Evidence.Key ? primary : error.SourceKey == concluded?.Evidence.Key ? concluded : null;
                if(source is null && !hasConclusion)
                    source = primary;
                AddLimit(error, source?.Index, source?.Evidence.Key);
                stopped = true;
                comparisonComplete = false;
            }
        }
        SelectionBinding BindPrimarySelection() {
            if(bindingRejection is not null)
                return new(null, SelectionBindingStatus.Rejected);
            bool unavailable = primary is null || primary.IndependentEvaluation?.IsComplete == false ||
                primary.Evidence.Kind == LicenseEvidenceKind.Unavailable;
            var binding = ComplianceEngine.BindSelection(selection, primary?.Evidence.Key, primary?.Evidence.Text,
                primary?.Comparable, unavailable, token, budget);
            if(binding.Rejected)
                RecordRejectedSelection();
            else if(binding.Status == SelectionBindingStatus.Unavailable)
                comparisonComplete = false;
            return binding;
        }
        IEnumerable<(ComplianceExpressionSource Source, ComplianceFinding Finding, string Term)> PairPresence(
            ComplianceExpressionSource declaration, ComplianceExpressionSource comparison) {
            foreach(var cause in causes) {
                token.ThrowIfCancellationRequested();
                if(cause.ProhibitedTerm is { } term)
                    yield return (cause.EvidenceIndex == 0 ? declaration : comparison, cause.Finding, term);
            }
        }
        void CompareAdditional(EvidenceSourceAssessment source) {
            if(source.Comparable is not { } expression) {
                if(source.IndependentEvaluation is { IsComplete: true } evaluation)
                    RecordConcern(source, EvidenceUninterpreted, evaluation.Finding.Span);
                return;
            }
            try {
                if(primary?.Comparable is { } primaryExpression)
                    source.PrimaryMatch = Compare(primary.Evidence, primaryExpression, source.Evidence, expression);
                else if(primary is null || primary.IndependentEvaluation?.IsComplete == false)
                    comparisonComplete = false;
                bool acceptedConclusion = conclusion?.Agreement is ConclusionAgreement.OriginalExpressions or
                    ConclusionAgreement.SuppliedSelection or ConclusionAgreement.InferredSelection;
                if(source.Evidence.Role == LicenseEvidenceRole.Observed && acceptedConclusion &&
                    concluded?.Comparable is { } accepted && source.PrimaryMatch != ConclusionOriginalMatch.Equal)
                    source.ConclusionMatch = Compare(concluded.Evidence, accepted, source.Evidence, expression);
            }
            catch(EvidenceLimitException error) {
                AddLimit(error, source.Index, source.Evidence.Key, hasSourceSpan: false);
                stopped = true;
                comparisonComplete = false;
                return;
            }
            if(source.PrimaryMatch == ConclusionOriginalMatch.Equal || source.ConclusionMatch == ConclusionOriginalMatch.Equal)
                return;
            if(source.PrimaryMatch == ConclusionOriginalMatch.ReferenceScopeUnverified ||
                source.ConclusionMatch == ConclusionOriginalMatch.ReferenceScopeUnverified)
                RecordConcern(source, EvidenceUninterpreted, expression.Root.Span);
            else if(source.PrimaryMatch == ConclusionOriginalMatch.Different || source.ConclusionMatch == ConclusionOriginalMatch.Different)
                RecordConcern(source, SourceConflict, expression.Root.Span);
        }
        internal static ComplianceFinding AttributeDisagreement(ComplianceFinding finding, ConclusionComparison comparison) {
            bool scopeUnverified = comparison.Relationship == ConclusionRelationship.ReferenceScopeUnverified ||
                comparison.Relationship == ConclusionRelationship.SelectionRejected &&
                comparison.OriginalMatch == ConclusionOriginalMatch.ReferenceScopeUnverified;
            if(finding.Reason == SourceConflict && scopeUnverified)
                return finding with { Reason = EvidenceUninterpreted };
            return finding;
        }
        void RecordConcern(EvidenceSourceAssessment source, ComplianceReason reason, SpdxSourceSpan? span) {
            try {
                budget.TakeWork(span: span);
            }
            catch(EvidenceLimitException error) {
                StopEvaluation(error, source);
            }
            // The disagreement or interpretation failure has already been established.
            source.Concern = AddCause(source, new(Review, reason) { Span = span });
        }
        ConclusionOriginalMatch Compare(LicenseEvidence left, SpdxParsedExpression leftExpression,
            LicenseEvidence right, SpdxParsedExpression rightExpression) {
            var comparer = new ExpressionStructureComparer(left.Document, right.Document, SpdxLicenseRegistry.Default, token, budget);
            return comparer.Compare(leftExpression.Root, rightExpression.Root);
        }
        void Skip(EvidenceLimitException error, int index) {
            firstSkipped ??= index;
            AddLimit(error, index, null);
            evaluationComplete = false;
            comparisonComplete &= !fixedComparisonRequested;
            stopped |= error.Limit.Kind == LicenseEvidenceLimitKind.EvaluationWork;
        }
        void StopEvaluation(EvidenceLimitException error, EvidenceSourceAssessment source) {
            AddLimit(error, source.Index, source.Evidence.Key);
            stopped = true;
            evaluationComplete = false;
            comparisonComplete &= !fixedComparisonRequested;
        }
        LicenseEvidenceCause AddCause(EvidenceSourceAssessment? source, ComplianceFinding finding, string? prohibitedTerm = null) {
            var cause = new LicenseEvidenceCause(source?.Index, source?.Evidence.Key, finding, prohibitedTerm);
            causes.Add(cause);
            profileReported |= finding.Reason == ProfileUnconfigured;
            return cause;
        }
        void AddLimit(EvidenceLimitException error, int? index, string? key, bool hasSourceSpan = true) {
            var limit = error.Limit;
            if(limit.Span is not null && (key is null || !hasSourceSpan))
                limit = new(limit.Kind, limit.Limit, limit.ObservedLowerBound, null);
            var finding = new ComplianceFinding(Unknown, LimitExceeded) { Span = limit.Span };
            // The stop diagnostic uses a reserved result slot independent of the exhausted budget.
            causes.Add(new(index, key, finding, limit: limit));
        }
        readonly record struct FieldAdmission(SpdxParsedExpression? Syntax, ComplianceEvaluation? Failure);
    }
}
