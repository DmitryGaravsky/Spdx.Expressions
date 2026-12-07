using System;

namespace Spdx.Compliance {
    /// <summary>Caller-supplied conclusion and completeness assertions for evaluating license evidence.</summary>
    public sealed class LicenseEvidenceOptions {
        /// <summary>Gets or initializes an explicitly designated conclusion, when supplied.</summary>
        /// <exception cref="ArgumentException">The conclusion has a declared or observed role, or is marked inapplicable.</exception>
        public LicenseEvidence? Conclusion {
            get;
            init {
                const string message = "A designated conclusion must have an unspecified or concluded role and must not be inapplicable.";
                if(value is not null && (value.Role is not (LicenseEvidenceRole.Unspecified or LicenseEvidenceRole.Concluded) ||
                    value.Applicability == LicenseEvidenceApplicability.NotApplicable))
                    throw new ArgumentException(message, nameof(Conclusion));
                field = value;
            }
        }
        /// <summary>Gets or initializes the interpretation of a uniquely reconstructible conclusion. Defaults to <see cref="ConclusionTrustMode.Audit"/>.</summary>
        public ConclusionTrustMode TrustMode {
            get;
            init {
                if(!Enum.IsDefined(value))
                    throw new ArgumentOutOfRangeException(nameof(TrustMode));
                field = value;
            }
        }
        /// <summary>Gets or initializes an optional selection for the primary evidence occurrence.
        /// Assigning a selection preserves the requested source key and exact text without checking the binding.</summary>
        public ConclusionSelection? Selection { get; init; }
        /// <summary>Gets or initializes whether all relevant source evidence was supplied. Defaults to true.</summary>
        public bool IsSourceComplete { get; init; } = true;
        /// <summary>Gets or initializes whether the caller completed its analysis of the inputs. Defaults to true.</summary>
        public bool IsInputAnalysisComplete { get; init; } = true;
    }
}
