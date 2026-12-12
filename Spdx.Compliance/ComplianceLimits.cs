using System;

namespace Spdx.Compliance {
    /// <summary>Inclusive resource ceilings for policy loading and license evidence processing.</summary>
    public sealed class ComplianceLimits {
        /// <summary>Maximum bytes acquired from each input stream.</summary>
        public int MaxInputBytes { get; init; } = 16 * 1024 * 1024;
        /// <summary>Maximum JSON depth, between 1 and 128.</summary>
        public int MaxJsonDepth { get; init; } = 64;
        /// <summary>Maximum component occurrences and, independently, structural issues per report, excluding the terminal limit issue.</summary>
        public int MaxFindings { get; init; } = 10_000;
        /// <summary>Maximum total license entries visited in one CycloneDX document or admitted for one license evidence evaluation.</summary>
        public int MaxLicenseEvidenceEntries { get; init; } = 40_000;
        /// <summary>Maximum total decoded UTF-16 license text in one CycloneDX document, or input text and source attribution in one license evidence evaluation.</summary>
        public int MaxLicenseEvidenceCharacters { get; init; } = 2 * 1024 * 1024;
        /// <summary>Maximum license evidence work units for one CycloneDX document or one license evidence evaluation. Default 1,048,576.</summary>
        /// <remarks>Includes expression visits, reference and rule checks, comparison, replay, result links and findings.
        /// The number of units used may change with the implementation.</remarks>
        public int MaxLicenseEvidenceWork { get; init; } = 1_048_576;
        /// <summary>Maximum UTF-16 units materialized in operand and related text across one CycloneDX document or one license evidence evaluation. Default 16,777,216.</summary>
        public int MaxLicenseEvidenceProjectedCharacters { get; init; } = 16 * 1024 * 1024;
        /// <summary>Maximum configured category memberships. Each explicitly empty classification counts once.</summary>
        public int MaxCategoryMemberships { get; init; } = 1_024;
        /// <summary>Maximum configured notice requirements for one effective exact term within a profile.</summary>
        public int MaxNoticeRequirementsPerTerm { get; init; } = 64;
        /// <summary>Maximum rule checks when validating the base policy and merged profile overrides.</summary>
        public int MaxEffectivePolicyChecks { get; init; } = 1_000_000;
        internal void ValidateEvidence() {
            ValidateEvidenceInput();
            ValidateEvidenceProcessing();
        }
        internal void ValidateCycloneDx() {
            Validate();
            ValidateEvidenceProcessing();
        }
        void ValidateEvidenceInput() {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceEntries);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceCharacters);
        }
        void ValidateEvidenceProcessing() {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceWork);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceProjectedCharacters);
        }
        internal void Validate() {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxInputBytes);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxJsonDepth);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxJsonDepth, 128);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxFindings);
            ValidateEvidenceInput();
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxCategoryMemberships);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxNoticeRequirementsPerTerm);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxEffectivePolicyChecks);
        }
    }
}
