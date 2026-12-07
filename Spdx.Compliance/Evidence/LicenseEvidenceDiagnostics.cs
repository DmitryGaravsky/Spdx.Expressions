using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>A cumulative ceiling that can interrupt processing of a set of license evidence.</summary>
    public enum LicenseEvidenceLimitKind {
        /// <summary>Number of admitted evidence entries.</summary>
        Entries,
        /// <summary>UTF-16 units of admitted input text and source attribution.</summary>
        InputCharacters,
        /// <summary>Work spent evaluating, comparing, and retaining evidence.</summary>
        EvaluationWork,
        /// <summary>UTF-16 units of materialized text projections.</summary>
        ProjectedCharacters
    }
    /// <summary>Machine-readable evidence of an exceeded cumulative ceiling.</summary>
    public sealed class LicenseEvidenceLimitExceeded {
        internal LicenseEvidenceLimitExceeded(LicenseEvidenceLimitKind kind, int limit, long observedLowerBound, SpdxSourceSpan? span) {
            Kind = kind;
            Limit = limit;
            ObservedLowerBound = observedLowerBound;
            Span = span;
        }
        /// <summary>Gets the ceiling that was exceeded.</summary>
        public LicenseEvidenceLimitKind Kind { get; }
        /// <summary>Gets the configured inclusive maximum in units of <see cref="Kind"/>.</summary>
        public int Limit { get; }
        /// <summary>Gets a lower bound greater than <see cref="Limit"/> established before stopping.</summary>
        public long ObservedLowerBound { get; }
        /// <summary>Gets the span in the attributed expression text when available.</summary>
        public SpdxSourceSpan? Span { get; }
    }
    /// <summary>A finding with its original evidence position and available limit information.</summary>
    public sealed class LicenseEvidenceCause {
        internal LicenseEvidenceCause(int? index, string? key, ComplianceFinding finding, string? prohibitedTerm = null,
            LicenseEvidenceLimitExceeded? limit = null) {
            EvidenceIndex = index;
            EvidenceKey = key;
            Finding = finding;
            ProhibitedTerm = prohibitedTerm;
            Limit = limit;
        }
        /// <summary>Gets the zero-based position in primary, optional conclusion, and additional evidence order.
        /// Null identifies a cause for the request as a whole.</summary>
        public int? EvidenceIndex { get; }
        /// <summary>Gets the source key, when the cause identifies an admitted source.</summary>
        public string? EvidenceKey { get; }
        /// <summary>Gets the policy finding, including any native SPDX diagnostic.</summary>
        public ComplianceFinding Finding { get; }
        /// <summary>Gets the exact policy term for a presence hit, when applicable.</summary>
        public string? ProhibitedTerm { get; }
        /// <summary>Gets the cumulative limit that stopped work, when applicable.</summary>
        public LicenseEvidenceLimitExceeded? Limit { get; }
    }
    /// <summary>Describes the completeness of evidence delivery and processing.</summary>
    public sealed class LicenseEvidenceCoverage {
        internal LicenseEvidenceCoverage(bool sourceComplete, bool inputAnalysisComplete, bool enumerationComplete,
            bool evaluationComplete, bool comparisonComplete, int processedCount, int? totalCount, int? firstSkippedIndex) {
            IsSourceComplete = sourceComplete;
            IsInputAnalysisComplete = inputAnalysisComplete;
            IsEnumerationComplete = enumerationComplete;
            IsEvaluationComplete = evaluationComplete;
            IsComparisonComplete = comparisonComplete;
            ProcessedCount = processedCount;
            TotalCount = totalCount;
            FirstSkippedIndex = firstSkippedIndex;
        }
        /// <summary>Gets whether the requested source evidence was supplied.</summary>
        public bool IsSourceComplete { get; }
        /// <summary>Gets whether the caller completed its analysis of the inputs.</summary>
        public bool IsInputAnalysisComplete { get; }
        /// <summary>Gets whether the additional evidence sequence reached its end.</summary>
        public bool IsEnumerationComplete { get; }
        /// <summary>Gets whether required source evaluation and presence checks finished within their ceilings.</summary>
        public bool IsEvaluationComplete { get; }
        /// <summary>Gets whether required structural comparisons and selection verification finished within their ceilings.</summary>
        public bool IsComparisonComplete { get; }
        /// <summary>Gets the number of admitted occurrences with a reported processing result, including partial results.</summary>
        public int ProcessedCount { get; }
        /// <summary>Gets the number of supplied occurrences when the whole input was enumerated.</summary>
        public int? TotalCount { get; }
        /// <summary>Gets the zero-based position of the first supplied occurrence without a processing result, when known.</summary>
        public int? FirstSkippedIndex { get; }
        /// <summary>Gets whether source delivery, input analysis, enumeration, evaluation and comparison completed.</summary>
        public bool IsComplete => IsSourceComplete && IsInputAnalysisComplete && IsEnumerationComplete &&
            IsEvaluationComplete && IsComparisonComplete;
    }
}
