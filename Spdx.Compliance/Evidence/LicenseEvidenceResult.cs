namespace Spdx.Compliance {
    /// <summary>The processing outcome of an individual admitted evidence occurrence.</summary>
    public enum LicenseEvidenceStatus {
        /// <summary>The original field was independently evaluated, including any field or syntax error.</summary>
        Evaluated,
        /// <summary>The source supplied material without an asserted SPDX interpretation.</summary>
        Uninterpreted,
        /// <summary>The source content was unavailable.</summary>
        Unavailable,
        /// <summary>The source was skipped because its applicability had not been established.</summary>
        ApplicabilityUnknown,
        /// <summary>The source was skipped because it does not apply.</summary>
        NotApplicable,
        /// <summary>A resource limit stopped the independent evaluation or prevented it from starting.</summary>
        LimitExceeded
    }
    /// <summary>Preserves the original evidence and its independent assessment.</summary>
    public sealed class LicenseEvidenceResult {
        internal LicenseEvidenceResult(LicenseEvidence evidence, LicenseEvidenceStatus status, ComplianceEvaluation? evaluation,
            bool presenceComplete, ConclusionOriginalMatch primaryMatch, ConclusionOriginalMatch conclusionMatch) {
            Evidence = evidence;
            Status = status;
            Evaluation = evaluation;
            IsPresenceCheckComplete = presenceComplete;
            PrimaryMatch = primaryMatch;
            ConclusionMatch = conclusionMatch;
        }
        /// <summary>Gets the admitted occurrence and its original attribution.</summary>
        public LicenseEvidence Evidence { get; }
        /// <summary>Gets the outcome of processing this occurrence.</summary>
        public LicenseEvidenceStatus Status { get; }
        /// <summary>Gets the independent policy evaluation, including available field diagnostics, when produced.</summary>
        public ComplianceEvaluation? Evaluation { get; }
        /// <summary>Gets whether the presence check on this occurrence completed. Inspect <see cref="Status"/>
        /// to identify occurrences for which a presence check was skipped or unnecessary.</summary>
        public bool IsPresenceCheckComplete { get; }
        /// <summary>Gets the structural match to the original primary expression when compared.</summary>
        public ConclusionOriginalMatch PrimaryMatch { get; }
        /// <summary>Gets the structural match to the accepted conclusion when compared.</summary>
        public ConclusionOriginalMatch ConclusionMatch { get; }
    }
}
