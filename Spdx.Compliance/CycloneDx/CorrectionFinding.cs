using System.Text.Json.Serialization;

namespace Spdx.Compliance {
    /// <summary>Independent verification of a declared correction.</summary>
    public enum CorrectionStatus {
        /// <summary>Markers were present under a policy without a pinned catalog.</summary>
        Unverified,
        /// <summary>Exactly one correction ID and one expected source were required.</summary>
        InvalidProvenance,
        /// <summary>The component name, version and NuGet PURL did not agree.</summary>
        PackageIdentityMismatch,
        /// <summary>The claim did not identify the winning NuGet correction.</summary>
        SelectorMismatch,
        /// <summary>The claim identified an entry for a different artifact kind.</summary>
        WrongArtifactKind,
        /// <summary>The component lacked the single matching concluded license.</summary>
        LicenseMismatch,
        /// <summary>The pinned catalog confirmed the correction.</summary>
        Verified,
        /// <summary>The operation has no selector contract or CycloneDX claim markers for the asserted artifact kind.</summary>
        UnsupportedArtifactKind,
        /// <summary>Independent identity or a required independently established version is unavailable.</summary>
        MissingTrustedIdentity,
        /// <summary>Multiple pinned rules could apply to the independently identified occurrence.</summary>
        AmbiguousSelector,
        /// <summary>The trusted version did not satisfy the syntax required by the selector.</summary>
        InvalidTrustedVersion
    }
    /// <summary>Applicability of pinned rules to an independently established occurrence, before checking the license claim.</summary>
    public enum CorrectionApplicability {
        /// <summary>No pinned catalog was available.</summary>
        NotChecked,
        /// <summary>The operation has no selector contract or CycloneDX claim markers for the asserted kind.</summary>
        UnsupportedArtifactKind,
        /// <summary>The occurrence or a required version lacks trusted identity.</summary>
        MissingTrustedIdentity,
        /// <summary>The trusted identity identifies a different kind.</summary>
        WrongArtifactKind,
        /// <summary>A required trusted version could not be interpreted by the range contract.</summary>
        InvalidTrustedVersion,
        /// <summary>No rule matched the trusted identity and version.</summary>
        NoMatchingRule,
        /// <summary>Several rules matched. The asserted rule ID cannot resolve the ambiguity.</summary>
        Ambiguous,
        /// <summary>One rule matched the trusted identity and version.</summary>
        Matched
    }
    /// <summary>Correction evidence carried alongside the distribution decision.</summary>
    /// <param name="Id">Claimed correction ID when unique and textual.</param>
    /// <param name="Source">Claimed source label when unique and textual.</param>
    /// <param name="Status">Independent verification outcome.</param>
    /// <param name="CatalogSha256">Verified catalog digest, when available.</param>
    public sealed record CorrectionFinding(string? Id, string? Source, CorrectionStatus Status, string? CatalogSha256) {
        /// <summary>Gets the asserted artifact kind for trusted-subject verification, when used.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ArtifactKind { get; internal init; }
        /// <summary>Gets whether the asserted source matches the label bound to the pinned catalog.
        /// Null means no source comparison was made through trusted-subject verification.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public bool? SourceMatchesCatalog { get; internal init; }
        /// <summary>Gets independent selector applicability for trusted-subject verification, when used.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public CorrectionApplicability? Applicability { get; internal init; }
        /// <summary>Gets the uniquely applicable rule ID for trusted-subject verification, when established.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ApplicableRuleId { get; internal init; }
        internal bool Failed => Status is not (CorrectionStatus.Verified or CorrectionStatus.Unverified);
    }
}
