using System.Collections.Immutable;
using System.Text.Json.Serialization;

namespace Spdx.Compliance {
    /// <summary>One source-identified license evaluation to include in a report or select out of it.</summary>
    /// <param name="Source">Unique ordinal source key. The CycloneDX projection uses the occurrence JSON Pointer.</param>
    /// <param name="Evaluation">Original effective evaluation with source text and findings.</param>
    public sealed record ComplianceEvaluationOccurrence(string Source, ComplianceEvaluation Evaluation) {
        readonly OccurrenceEvidence? evidence;
        internal ComplianceEvaluationOccurrence(string source, ComplianceEvaluation evaluation,
            ComponentOccurrence? component = null, CycloneDxComponentEvidence? detail = null, ConclusionEvaluation? conclusion = null,
            LicenseEvidenceEvaluation? evidenceEvaluation = null)
            : this(source, evaluation) {
            evidence = new(source, evaluation, component, detail, conclusion, evidenceEvaluation);
        }
        OccurrenceEvidence? MatchingEvidence => evidence is not null && evidence.Source == Source &&
            ReferenceEquals(evidence.Evaluation.Finding, Evaluation?.Finding) && evidence.Evaluation == Evaluation ? evidence : null;
        /// <summary>Gets the component's structural role and reported identity for CycloneDX input.</summary>
        public ComponentOccurrence? Component => MatchingEvidence?.Component;
        /// <summary>Gets per-occurrence evidence, including action and decision source pointers, for detailed CycloneDX input.</summary>
        public CycloneDxComponentEvidence? Evidence => MatchingEvidence?.Detail;
        /// <summary>Gets the full original conclusion from a standalone conclusion or a designated pair within an evidence evaluation.
        /// Occurrence evidence is available when the original key and evaluation inputs still match.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ConclusionEvaluation? Conclusion => MatchingEvidence?.Conclusion ?? EvidenceEvaluation?.Conclusion;
        /// <summary>Gets the full evidence result when projected using <see cref="LicenseEvidenceEvaluation.ToOccurrence"/>
        /// and the original key and effective evaluation still match.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public LicenseEvidenceEvaluation? EvidenceEvaluation => MatchingEvidence?.EvidenceEvaluation;
        sealed record OccurrenceEvidence(string Source, ComplianceEvaluation Evaluation, ComponentOccurrence? Component,
            CycloneDxComponentEvidence? Detail, ConclusionEvaluation? Conclusion, LicenseEvidenceEvaluation? EvidenceEvaluation);
    }
    /// <summary>Included occurrences sharing an outcome and structural role within one effective policy group.</summary>
    /// <param name="Decision">Effective decision.</param>
    /// <param name="Reason">Effective reason.</param>
    /// <param name="IsComplete">Whether the evaluations in this bucket completed.</param>
    /// <param name="Role">Structural role for CycloneDX occurrences, or null for general evaluations.</param>
    /// <param name="Occurrences">Occurrences in input order.</param>
    public sealed record ComplianceOutcomeBucket(ComplianceDecision Decision, ComplianceReason Reason, bool IsComplete,
        ComponentRole? Role, ImmutableArray<ComplianceEvaluationOccurrence> Occurrences);
    /// <summary>One projected action linked to its occurrence and original source coordinates.</summary>
    /// <param name="Occurrence">Evaluation that produced this action.</param>
    /// <param name="Action">Original action and its evidence.</param>
    /// <param name="RequiredChoices">Open choices for a contingent action's first path, or empty for a current action.
    /// A shared notice action retains its other paths in <see cref="ComplianceAction.NoticeSources"/>.</param>
    public sealed record ComplianceActionOccurrence(ComplianceEvaluationOccurrence Occurrence, ComplianceAction Action,
        ImmutableArray<OrSelection> RequiredChoices);
    /// <summary>Projected actions sharing kind and reason within one effective policy group.</summary>
    /// <param name="Kind">Action kind.</param>
    /// <param name="Reason">Action reason.</param>
    /// <param name="Current">Current actions, in occurrence and source order.</param>
    /// <param name="Contingent">Actions contingent on open choices, in occurrence and source order.
    /// Each shared action is counted once per occurrence, with all original conditions retained.</param>
    public sealed record ComplianceActionBucket(ComplianceActionKind Kind, ComplianceReason Reason,
        ImmutableArray<ComplianceActionOccurrence> Current, ImmutableArray<ComplianceActionOccurrence> Contingent);
    /// <summary>Included occurrences evaluated under one exact policy and one profile identity.</summary>
    /// <param name="Policy">Exact policy identity, including its correction catalog digest when pinned.</param>
    /// <param name="Profile">Requested profile name, retained for legacy and unconfigured profiles.</param>
    /// <param name="EffectiveProfile">Matched schema 2 profile, when available.</param>
    /// <param name="Outcomes">Outcome buckets in order of first encounter.</param>
    /// <param name="Actions">Action buckets in order of first encounter.</param>
    public sealed record CompliancePolicyAggregate(CompliancePolicyIdentity Policy, string Profile, string? EffectiveProfile,
        ImmutableArray<ComplianceOutcomeBucket> Outcomes, ImmutableArray<ComplianceActionBucket> Actions);
    /// <summary>Coverage and grouped outcomes for a selected subset of source-identified evaluations.</summary>
    /// <param name="Included">Selected, available occurrences in input order.</param>
    /// <param name="Excluded">Available occurrences omitted by the filter, in input order.</param>
    /// <param name="Policies">Groups of included occurrences in order of first encounter.</param>
    /// <param name="IsComplete">Whether the source projection and every available evaluation completed, including exclusions.</param>
    /// <param name="TotalOccurrenceCount">Count of all source occurrences when enumeration was complete, or null when
    /// unprocessed coverage is unknown. The included and excluded counts always reconcile to the available occurrences.</param>
    public sealed record ComplianceAggregate(ImmutableArray<ComplianceEvaluationOccurrence> Included,
        ImmutableArray<ComplianceEvaluationOccurrence> Excluded, ImmutableArray<CompliancePolicyAggregate> Policies,
        bool IsComplete, int? TotalOccurrenceCount);
    /// <summary>Aggregated CycloneDX occurrences and the document diagnostics that qualify their coverage.</summary>
    /// <param name="Policy">The source report's policy identity, including when there are no included findings.</param>
    /// <param name="Summary">Selected occurrences, exclusions, policy buckets, actions and coverage.</param>
    /// <param name="Issues">All original document issues, independent of the occurrence filter.</param>
    public sealed record CycloneDxAggregate(CompliancePolicyIdentity Policy, ComplianceAggregate Summary,
        ImmutableArray<CycloneDxIssue> Issues);
}
