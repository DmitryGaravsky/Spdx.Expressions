using System;

namespace Spdx.Compliance {
    /// <summary>Inclusive resource ceilings for policy, catalog and CycloneDX loading.</summary>
    public sealed class ComplianceLimits {
        /// <summary>Maximum bytes acquired from each input stream.</summary>
        public int MaxInputBytes { get; init; } = 16 * 1024 * 1024;
        /// <summary>Maximum JSON depth, between 1 and 128.</summary>
        public int MaxJsonDepth { get; init; } = 64;
        /// <summary>Maximum stored component occurrences per report.</summary>
        public int MaxFindings { get; init; } = 10_000;
        /// <summary>Maximum total license array entries visited by combined or detailed CycloneDX analysis.</summary>
        public int MaxLicenseEvidenceEntries { get; init; } = 40_000;
        /// <summary>Maximum total decoded UTF-16 license text processed by combined or detailed CycloneDX analysis.</summary>
        public int MaxLicenseEvidenceCharacters { get; init; } = 2 * 1024 * 1024;
        /// <summary>Maximum configured category memberships. Each explicitly empty classification counts once.</summary>
        public int MaxCategoryMemberships { get; init; } = 1_024;
        /// <summary>Maximum configured notice requirements for one effective exact term within a profile.</summary>
        public int MaxNoticeRequirementsPerTerm { get; init; } = 64;
        /// <summary>Maximum rule checks when validating the base policy and merged profile overrides.</summary>
        public int MaxEffectivePolicyChecks { get; init; } = 1_000_000;
        internal void Validate() {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxInputBytes);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxJsonDepth);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxJsonDepth, 128);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxFindings);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceEntries);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxLicenseEvidenceCharacters);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxCategoryMemberships);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxNoticeRequirementsPerTerm);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxEffectivePolicyChecks);
        }
    }
}
