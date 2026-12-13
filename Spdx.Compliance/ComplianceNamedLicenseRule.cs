using System.Collections.Immutable;

namespace Spdx.Compliance {
    /// <summary>A validated group of exact license names configured in a compliance policy.</summary>
    public sealed class ComplianceNamedLicenseRule {
        internal ComplianceNamedLicenseRule(ImmutableArray<string> names, string? declaredLicense, string? license, string? owner) {
            Names = names;
            DeclaredLicense = declaredLicense;
            License = license;
            Owner = owner;
        }
        /// <summary>Gets the nonempty list of decoded names with their original spelling and order.</summary>
        public ImmutableArray<string> Names { get; }
        /// <summary>Gets the configured SPDX license term before canonicalization, or null if no term is configured.</summary>
        public string? DeclaredLicense { get; }
        /// <summary>Gets the canonical simple SPDX license term, including any plus suffix, before policy term alias rewrites.</summary>
        /// <remarks>Null when <see cref="DeclaredLicense"/> is null.</remarks>
        public string? License { get; }
        /// <summary>Gets the exact configured owner, or null if no owner is configured.</summary>
        /// <remarks>Establishing ownership requires independent evidence from the caller.</remarks>
        public string? Owner { get; }
    }
}
