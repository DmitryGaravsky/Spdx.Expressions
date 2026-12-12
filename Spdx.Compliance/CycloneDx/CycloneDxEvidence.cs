using System;
using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;

namespace Spdx.Compliance {
    /// <summary>How the CycloneDX adapter interprets an eligible declaration and conclusion pair.</summary>
    public enum CycloneDxConclusionMode {
        /// <summary>Use the original primary-field and observation conflict rules.</summary>
        Legacy,
        /// <summary>Compare eligible pairs and expose hypothetical replay. An inferred choice remains unresolved.</summary>
        Audit,
        /// <summary>Accept a uniquely reconstructible choice in eligible evidence, subject to all policy checks.</summary>
        AcceptUniqueSelection
    }
    /// <summary>Overrides evidence interpretation for one analysis or occurrence.</summary>
    public sealed class CycloneDxEvidenceOptions {
        /// <summary>Conclusion interpretation. Null inherits the analysis or policy default.</summary>
        public CycloneDxConclusionMode? ConclusionMode { get; init; }
        /// <summary>Check presence across every supplied license source. Null inherits the analysis or policy default.
        /// The primary field and both sides of an eligible replay pair always receive applicable presence checks.</summary>
        public bool? CheckAllEvidencePresence { get; init; }
    }
    /// <summary>Occurrence-local evidence overrides and replay request.</summary>
    public sealed class CycloneDxOccurrenceOptions {
        /// <summary>Overrides interpretation and presence independently for this occurrence.</summary>
        public CycloneDxEvidenceOptions? Evidence { get; init; }
        /// <summary>Exact selections bound to the eligible declaration, or to the single primary field for an unpaired occurrence.
        /// Use the field JSON Pointer as the source key. A budget can leave binding unavailable without changing its target.</summary>
        public ConclusionSelection? Selection { get; init; }
        /// <summary>Declared artifact kind for the occurrence's correction claim. Null uses the legacy correction path.
        /// Set this even when trusted identity is unavailable to report that missing evidence explicitly.
        /// An explicit kind without configured claim markers produces an unsupported correction result.</summary>
        public string? CorrectionArtifactKind { get; init; }
        /// <summary>Occurrence identity independently established by the caller. Supply the declared
        /// <see cref="CorrectionArtifactKind"/> separately.</summary>
        public TrustedCorrectionSubject? CorrectionSubject { get; init; }
    }
    /// <summary>Whether the value comes from the primary or observed license fields.</summary>
    public enum CycloneDxLicenseRole {
        /// <summary>A value at or under the component's licenses property.</summary>
        Primary,
        /// <summary>A value at or under the component's evidence.licenses property.</summary>
        Observation
    }
    /// <summary>The structural form of a projected license source.</summary>
    public enum CycloneDxLicenseForm {
        /// <summary>A missing, empty or malformed collection.</summary>
        Collection,
        /// <summary>An entry without a usable license member, or a malformed license object.</summary>
        Entry,
        /// <summary>An expression slot.</summary>
        Expression,
        /// <summary>An SPDX license ID slot.</summary>
        Id,
        /// <summary>A textual name slot.</summary>
        Name
    }
    /// <summary>One projected source and its independent field result. Spans refer to its decoded string.</summary>
    /// <param name="Pointer">JSON Pointer of the value. This is also its replay key.</param>
    /// <param name="Role">Structural source role, independent of any acknowledgement.</param>
    /// <param name="Form">Structural source form.</param>
    /// <param name="RawValue">Original value, including a raw null or Undefined for absence.</param>
    /// <param name="RawEntry">Containing entry or collection, preserving acknowledgements, URL and other members.</param>
    /// <param name="Acknowledgement">Text at the form's acknowledgement location, when supplied as a string.</param>
    /// <param name="Evaluation">Independent field result before a combined conclusion or presence decision.</param>
    public sealed record CycloneDxLicenseSource(string Pointer, CycloneDxLicenseRole Role, CycloneDxLicenseForm Form,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement RawValue,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] JsonElement RawEntry,
        string? Acknowledgement, ComplianceEvaluation Evaluation);
    /// <summary>A policy fact at its original JSON field, collection or component.</summary>
    /// <param name="Pointer">JSON Pointer of the relevant source or component.</param>
    /// <param name="Finding">Decision and evidence. For an enclosing component cause, use
    /// <see cref="ComplianceEvaluation.SourceKey"/> on the effective evaluation to locate its enclosed expression tree.</param>
    /// <param name="ProhibitedTerm">Exact matched presence rule, when applicable.</param>
    public sealed record CycloneDxLicenseCause(string Pointer, ComplianceFinding Finding, string? ProhibitedTerm = null);
    /// <summary>Coverage of the per-occurrence evidence projection and enabled presence checks.</summary>
    /// <param name="IsComplete">Whether traversal and field evaluation finished within their budgets.</param>
    /// <param name="FirstSkippedPointer">First value skipped by a cumulative budget, if any. Native per-field limits
    /// are reported on the individual sources.</param>
    public sealed record CycloneDxEvidenceCoverage(bool IsComplete, string? FirstSkippedPointer) {
        /// <summary>Gets the cumulative evidence limits that affected this occurrence.</summary>
        [JsonIgnore]
        public ImmutableArray<CycloneDxEvidenceLimit> Limits { get; internal init; } = [];
    }
    /// <summary>A cumulative evidence limit with its original component and field coordinates.</summary>
    public sealed class CycloneDxEvidenceLimit {
        internal CycloneDxEvidenceLimit(string componentPointer, string pointer, LicenseEvidenceLimitExceeded limit) {
            ComponentPointer = componentPointer;
            Pointer = pointer;
            Limit = limit;
        }
        /// <summary>Gets the JSON Pointer of the component where the limit was exceeded.</summary>
        public string ComponentPointer { get; }
        /// <summary>Gets the most precise available JSON Pointer for the limit's origin.</summary>
        public string Pointer { get; }
        /// <summary>Gets the exceeded limit and its available measurement. Any span refers to the decoded field text.</summary>
        public LicenseEvidenceLimitExceeded Limit { get; }
    }
    /// <summary>Evidence, comparison and effective source coordinates for a single component occurrence.</summary>
    /// <param name="Component">The occurrence and its ordinal JSON Pointer.</param>
    /// <param name="ConclusionMode">The effective evidence interpretation.</param>
    /// <param name="CheckAllEvidencePresence">Whether whole-evidence presence was requested.</param>
    /// <param name="Sources">Retained license fields and shapes, in projection order.</param>
    /// <param name="Conclusion">Shared-engine comparison and independent policy evidence for an eligible pair.</param>
    /// <param name="RequestedSelection">The caller's explicit source-bound replay request, if any.</param>
    /// <param name="EffectiveCause">The decisive finding and its source coordinates after all checks.</param>
    /// <param name="Causes">Independent contributing facts in discovery order, including conflicts, rejected replay, presence
    /// and correction mismatch. Equivalent facts at the same pointer appear once even if replay rebuilt the finding.
    /// Distinct source spans, policy findings and pointers remain visible.</param>
    /// <param name="ActionSourcePointer">Source coordinates of actions on the effective evaluation, when advice is eligible.</param>
    /// <param name="Coverage">Whether the evidence scan finished.</param>
    public sealed record CycloneDxComponentEvidence(ComponentOccurrence Component, CycloneDxConclusionMode ConclusionMode,
        bool CheckAllEvidencePresence, ImmutableArray<CycloneDxLicenseSource> Sources, ConclusionEvaluation? Conclusion,
        ConclusionSelection? RequestedSelection, CycloneDxLicenseCause EffectiveCause, ImmutableArray<CycloneDxLicenseCause> Causes,
        string? ActionSourcePointer, CycloneDxEvidenceCoverage Coverage) {
        internal CycloneDxEvidenceBinding? Binding { get; init; }
        /// <summary>Gets the occurrence and its ordinal JSON Pointer.</summary>
        public ComponentOccurrence Component {
            get;
            init {
                if(!ReferenceEquals(field, value))
                    Binding = null;
                field = value;
            }
        } = Component;
        /// <summary>Gets the effective evidence interpretation.</summary>
        public CycloneDxConclusionMode ConclusionMode {
            get;
            init {
                if(field != value)
                    Binding = null;
                field = value;
            }
        } = ConclusionMode;
        /// <summary>Gets whether whole-evidence presence was requested.</summary>
        public bool CheckAllEvidencePresence {
            get;
            init {
                if(field != value)
                    Binding = null;
                field = value;
            }
        } = CheckAllEvidencePresence;
        /// <summary>Gets retained license fields and shapes in projection order.</summary>
        public ImmutableArray<CycloneDxLicenseSource> Sources {
            get;
            init {
                if(field != value)
                    Binding = null;
                field = value;
            }
        } = Sources;
        /// <summary>Gets the independent policy evidence and comparison of the eligible pair.</summary>
        public ConclusionEvaluation? Conclusion {
            get;
            init {
                if(!ReferenceEquals(field, value))
                    Binding = null;
                field = value;
            }
        } = Conclusion;
        /// <summary>Gets the caller's explicit source-bound replay request, if any.</summary>
        public ConclusionSelection? RequestedSelection {
            get;
            init {
                if(!ReferenceEquals(field, value))
                    Binding = null;
                field = value;
            }
        } = RequestedSelection;
        /// <summary>Gets the decisive finding and its original source coordinates.</summary>
        public CycloneDxLicenseCause EffectiveCause {
            get;
            init {
                if(!ReferenceEquals(field, value))
                    Binding = null;
                field = value;
            }
        } = EffectiveCause;
        /// <summary>Gets independent contributing facts in discovery order.</summary>
        public ImmutableArray<CycloneDxLicenseCause> Causes {
            get;
            init {
                if(field != value)
                    Binding = null;
                field = value;
            }
        } = Causes;
        /// <summary>Gets the source coordinates for eligible actions.</summary>
        public string? ActionSourcePointer {
            get;
            init {
                if(field != value)
                    Binding = null;
                field = value;
            }
        } = ActionSourcePointer;
        /// <summary>Gets the coverage of the occurrence's evidence scan.</summary>
        public CycloneDxEvidenceCoverage Coverage {
            get;
            init {
                if(!ReferenceEquals(field, value))
                    Binding = null;
                field = value;
            }
        } = Coverage;
    }
    /// <summary>The ordinary report with additional evidence indexed in the same occurrence order.</summary>
    /// <remarks>The default <c>System.Text.Json</c> converter supports serialization. Deserialization of an otherwise
    /// valid JSON object throws <see cref="NotSupportedException"/>.
    /// Analyze the original document again to obtain a detailed report.</remarks>
    /// <param name="Report">Component evaluations, correction outcomes and document issues.</param>
    /// <param name="Evidence">Detailed evidence aligned by index with the report's findings.</param>
    public sealed record CycloneDxDetailedReport(CycloneDxReport Report, ImmutableArray<CycloneDxComponentEvidence> Evidence) : IJsonOnDeserialized {
        void IJsonOnDeserialized.OnDeserialized() {
            ResultJson.RejectDeserialization();
        }
        /// <summary>Gets whether the report and evidence match and all evaluation and evidence scans finished.</summary>
        public bool IsComplete {
            get {
                return CycloneDxReportIntegrity.CheckDetailed(this, default, out bool complete) && complete;
            }
        }
        /// <summary>Checks whether the report and evidence retain their original analysis, occurrence order and source coordinates.</summary>
        /// <remarks>A correctly linked report can be incomplete. This check uses the supplied results without re-evaluating the policy.</remarks>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public bool HasMatchingEvidence(CancellationToken cancellationToken = default) {
            return CycloneDxReportIntegrity.CheckDetailed(this, cancellationToken, out _);
        }
    }
    readonly record struct CycloneDxInterpretation(CycloneDxConclusionMode Mode, bool AllPresence) {
        internal CycloneDxInterpretation With(CycloneDxEvidenceOptions? options) {
            var mode = options?.ConclusionMode ?? Mode;
            if(mode is not (CycloneDxConclusionMode.Legacy or CycloneDxConclusionMode.Audit or CycloneDxConclusionMode.AcceptUniqueSelection))
                throw new ArgumentOutOfRangeException(nameof(options), "Unknown CycloneDX conclusion mode.");
            return new(mode, options?.CheckAllEvidencePresence ?? AllPresence);
        }
    }
}
