using System;
using System.Collections.Immutable;

namespace Spdx.Compliance {
    /// <summary>The separate source assessments, policy decision, and coverage of an evidence request.</summary>
    public sealed class LicenseEvidenceEvaluation {
        internal LicenseEvidenceEvaluation(LicenseEvidenceResult? primary, LicenseEvidenceResult? conclusionSource,
            ImmutableArray<LicenseEvidenceResult> additionalEvidence, ConclusionEvaluation? conclusion,
            ConclusionTrustMode trustMode, bool hasRequestedSelection, ConclusionSelection? requestedSelection,
            ComplianceEvaluation? baseEvaluation, ComplianceEvaluation effectiveEvaluation,
            ImmutableArray<LicenseEvidenceCause> causes, LicenseEvidenceCause effectiveCause, LicenseEvidenceCoverage coverage) {
            Primary = primary;
            ConclusionSource = conclusionSource;
            AdditionalEvidence = additionalEvidence;
            Conclusion = conclusion;
            TrustMode = trustMode;
            HasRequestedSelection = hasRequestedSelection;
            RequestedSelection = requestedSelection;
            BaseEvaluation = baseEvaluation;
            EffectiveEvaluation = effectiveEvaluation;
            Causes = causes;
            EffectiveCause = effectiveCause;
            Coverage = coverage;
        }
        /// <summary>Gets the primary assessment, or null if the occurrence could not be admitted.</summary>
        public LicenseEvidenceResult? Primary { get; }
        /// <summary>Gets the designated conclusion's independent assessment when supplied and admitted.</summary>
        public LicenseEvidenceResult? ConclusionSource { get; }
        /// <summary>Gets additional admitted occurrences and their assessments in input order.</summary>
        public ImmutableArray<LicenseEvidenceResult> AdditionalEvidence { get; }
        /// <summary>Gets the policy evaluation and agreement of the designated pair, when both sources could be compared.</summary>
        public ConclusionEvaluation? Conclusion { get; }
        /// <summary>Gets the caller's chosen mode for interpreting a unique reconstruction of the conclusion.</summary>
        public ConclusionTrustMode TrustMode { get; }
        /// <summary>Gets whether the caller supplied a selection, including a selection that could not be admitted.</summary>
        public bool HasRequestedSelection { get; }
        /// <summary>Gets the caller's requested selection if supplied and admitted. Admission does not verify the selection.</summary>
        public ConclusionSelection? RequestedSelection { get; }
        /// <summary>Gets the completed assessment of the primary source and any designated conclusion and selection,
        /// before considering additional evidence or caller assertions about coverage.</summary>
        public ComplianceEvaluation? BaseEvaluation { get; }
        /// <summary>Gets the final policy decision and its safe action projection.</summary>
        public ComplianceEvaluation EffectiveEvaluation { get; }
        /// <summary>Gets the available findings and their evidence attribution, including the decisive cause.</summary>
        public ImmutableArray<LicenseEvidenceCause> Causes { get; }
        /// <summary>Gets the decisive cause, which is also included in <see cref="Causes"/>.</summary>
        public LicenseEvidenceCause EffectiveCause { get; }
        /// <summary>Gets the independently recorded aspects of request completeness and the input counters.</summary>
        public LicenseEvidenceCoverage Coverage { get; }
        /// <summary>Gets whether evidence delivery, analysis, enumeration, evaluation and comparison were complete.</summary>
        public bool IsComplete => Coverage.IsComplete;
        /// <summary>Creates one aggregate occurrence containing the effective evaluation and this full evidence result.
        /// The occurrence key identifies the sample in the aggregate independently of the individual evidence keys.</summary>
        /// <param name="source">The unique ordinal source key for the occurrence.</param>
        /// <exception cref="ArgumentException">The occurrence key is empty or consists only of white space.</exception>
        /// <exception cref="ArgumentNullException">The occurrence key is null.</exception>
        public ComplianceEvaluationOccurrence ToOccurrence(string source) {
            ArgumentException.ThrowIfNullOrWhiteSpace(source);
            return new(source, EffectiveEvaluation, evidenceEvaluation: this);
        }
    }
}
