using System;
using System.Collections.Immutable;
using System.Text.Json.Serialization;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>The outcome of applying a distribution policy to one supplied declaration.</summary>
    public enum ComplianceDecision {
        /// <summary>The applicable rules allow distribution under the supplied evidence.</summary>
        Allow,
        /// <summary>The applicable rules deny distribution.</summary>
        Deny,
        /// <summary>A required choice or delivery check remains open.</summary>
        Conditional,
        /// <summary>A human policy determination or better evidence is required.</summary>
        Review,
        /// <summary>There is insufficient information to determine the outcome.</summary>
        Unknown,
        /// <summary>The declaration or recorded choice is invalid.</summary>
        Invalid
    }
    /// <summary>Stable reasons for license decisions. Serialize names instead of ordinal values.</summary>
    public enum ComplianceReason {
        /// <summary>Profile is absent from the supplied policy.</summary>
        ProfileUnconfigured,
        /// <summary>No license field was supplied.</summary>
        FieldMissing,
        /// <summary>A string field is empty.</summary>
        FieldEmpty,
        /// <summary>Explicit SPDX NONE.</summary>
        FieldNone,
        /// <summary>Explicit SPDX NOASSERTION.</summary>
        FieldNoassertion,
        /// <summary>The observed value has an unsupported shape or identifier slot.</summary>
        WrongField,
        /// <summary>The license array is empty.</summary>
        NoLicenseEntries,
        /// <summary>The component supplies multiple declarations.</summary>
        MultipleEntries,
        /// <summary>The SPDX parser rejected the syntax.</summary>
        InvalidSyntax,
        /// <summary>A configured or native expression budget was exhausted.</summary>
        LimitExceeded,
        /// <summary>The named license points to a file without identifying its terms.</summary>
        FileOnly,
        /// <summary>The name has no applicable configured alias or ownership rule.</summary>
        NamedTerms,
        /// <summary>No matching trusted owner confirmation was supplied.</summary>
        OwnershipUnconfirmed,
        /// <summary>The original license name and versioned identity match the owner rule.</summary>
        OwnershipConfirmed,
        /// <summary>The identifier is absent from the license catalogue.</summary>
        UnknownId,
        /// <summary>The identifier is deprecated in the license catalogue.</summary>
        DeprecatedId,
        /// <summary>No applicable distribution rule exists.</summary>
        NoPolicyRule,
        /// <summary>An explicit allow rule applies.</summary>
        ListedAllow,
        /// <summary>An explicit deny rule applies.</summary>
        ListedDeny,
        /// <summary>A license with plus has no exact or-later rule.</summary>
        OrLaterUnlisted,
        /// <summary>The complete WITH pair is explicitly allowed.</summary>
        PairAllowed,
        /// <summary>The complete WITH pair has no exact rule.</summary>
        PairUnlisted,
        /// <summary>The complete WITH pair is explicitly denied.</summary>
        PairDenied,
        /// <summary>The selected presence-ban profile prohibits an occurrence.</summary>
        ProhibitedPresence,
        /// <summary>One conjunct is denied.</summary>
        AndDenied,
        /// <summary>One conjunct is invalid.</summary>
        AndInvalid,
        /// <summary>One conjunct requires review or is unknown.</summary>
        AndUnresolved,
        /// <summary>One conjunct has an open condition; the others are allowed or conditional.</summary>
        AndConditional,
        /// <summary>Every conjunct is allowed.</summary>
        AndAllAllowed,
        /// <summary>An eligible alternative exists but no choice has been recorded.</summary>
        ChoiceRequired,
        /// <summary>The supplied choice identifies exactly one direct alternative and it is allowed.</summary>
        ChoiceAllowed,
        /// <summary>The chosen alternative is denied.</summary>
        ChoiceDenied,
        /// <summary>The supplied choices are stale, mixed, duplicated, invalid or outside the active route.</summary>
        SelectionMismatch,
        /// <summary>Every alternative is denied.</summary>
        OrAllDenied,
        /// <summary>There is no eligible alternative and at least one alternative is unresolved.</summary>
        OrUnresolved,
        /// <summary>The reference could not be resolved with the supplied evidence.</summary>
        ReferenceUnresolved,
        /// <summary>The source document has no binding for the qualifier.</summary>
        AliasUnknown,
        /// <summary>The target document has no matching definition.</summary>
        DefinitionMissing,
        /// <summary>The resolved definition matches the approved document, identifier and digest.</summary>
        ReferenceApproved,
        /// <summary>The resolved definition has no matching approval.</summary>
        ReferenceUnapproved,
        /// <summary>The configured notice has the expected digest.</summary>
        NoticeVerified,
        /// <summary>The complete delivery inventory lacks the required notice.</summary>
        NoticeMissing,
        /// <summary>The supplied notice digest differs from the obligation.</summary>
        NoticeMismatch,
        /// <summary>There is insufficient delivery evidence to verify the notice.</summary>
        NoticeUnverified,
        /// <summary>Observed license evidence differs from the declaration.</summary>
        SourceConflict,
        /// <summary>A legacy pending correction route requires confirmation without a catalog.</summary>
        CorrectionUnconfirmed,
        /// <summary>A correction claim failed verification against the pinned catalog.</summary>
        CorrectionMismatch,
        /// <summary>A term alias produces a WITH pair and the original occurrence already has an exception.</summary>
        AliasExceptionConflict,
        /// <summary>The requested source evidence was not fully acquired.</summary>
        EvidenceSourceIncomplete,
        /// <summary>The caller's analysis of the supplied sources is incomplete.</summary>
        EvidenceAnalysisIncomplete,
        /// <summary>Applicability of the supplied evidence was not established.</summary>
        EvidenceApplicabilityUnknown,
        /// <summary>The supplied evidence could not be interpreted for evaluation or comparison.</summary>
        EvidenceUninterpreted
    }
    /// <summary>An immutable explanation for an expression, operand or declaration-level decision.</summary>
    /// <remarks>The default <c>System.Text.Json</c> converter supports serialization. Deserialization of an otherwise
    /// valid JSON object throws <see cref="NotSupportedException"/>.
    /// Evaluate the original inputs again to obtain a finding.</remarks>
    /// <param name="Decision">Policy outcome.</param>
    /// <param name="Reason">Machine-readable reason.</param>
    public sealed record ComplianceFinding(ComplianceDecision Decision, ComplianceReason Reason) : IJsonOnDeserialized {
        void IJsonOnDeserialized.OnDeserialized() {
            ResultJson.RejectDeserialization();
        }
        /// <summary>Gets the original operand text, when applicable.</summary>
        public string? Operand { get; internal init; }
        /// <summary>Gets the range in the original input string, when applicable.</summary>
        public SpdxSourceSpan? Span { get; internal init; }
        /// <summary>Gets the left operand range of a WITH pair, when applicable.</summary>
        public SpdxSourceSpan? LicenseSpan { get; internal init; }
        /// <summary>Gets the exception identifier range of a WITH pair, when applicable.</summary>
        public SpdxSourceSpan? ExceptionSpan { get; internal init; }
        /// <summary>Gets the operand type, when applicable.</summary>
        public SpdxExpressionKind? Kind { get; internal init; }
        /// <summary>Gets all child explanations in source order, including unselected alternatives.</summary>
        public ImmutableArray<ComplianceFinding> Children { get; internal init; } = [];
        /// <summary>Gets the eligible direct alternatives when a choice is still open.</summary>
        public ImmutableArray<string> Choices { get; internal init; } = [];
        /// <summary>Gets the selected operand text, or the attempted legacy text on a mismatch.</summary>
        public string? Selection { get; internal init; }
        /// <summary>Gets the selected operand index in the full direct child list.</summary>
        public int? SelectedIndex { get; internal init; }
        /// <summary>Gets the canonical SPDX license identifier when the simple license is known.</summary>
        public string? CanonicalLicenseId { get; internal init; }
        /// <summary>Gets whether the known simple license identifier is deprecated in the registry.</summary>
        public bool? IsDeprecated { get; internal init; }
        /// <summary>Gets available reference resolution and approval evidence.</summary>
        public ReferenceFinding? Reference { get; internal init; }
        /// <summary>Gets available delivery evidence.</summary>
        public NoticeFinding? Notice { get; internal init; }
        /// <summary>Gets every applicable schema 2 plural notice result in policy order, including failed and verified
        /// requirements, or null when the operand has no plural notice requirements.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ImmutableArray<NoticeRequirementFinding>? NoticeRequirements { get; internal init; }
        /// <summary>Gets available ownership evidence.</summary>
        public OwnershipFinding? Ownership { get; internal init; }
        /// <summary>Gets conflicting observed texts in source order.</summary>
        public ImmutableArray<string> ConflictingObservations { get; internal init; } = [];
        /// <summary>Gets the configured license identifier for a named alias evaluated as an SPDX ID.</summary>
        public string? AliasTarget { get; internal init; }
        /// <summary>Gets the applicable schema 2 alias and its original and effective SPDX terms, when present.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ComplianceTermAlias? TermAlias { get; internal init; }
        /// <summary>Gets the matched presence key for a global ban or a ban on an aliased term or exact WITH pair.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ProhibitedTerm { get; internal init; }
        /// <summary>Gets the correction claim ID associated with a legacy pending rule.</summary>
        public string? PendingCorrectionId { get; internal init; }
        /// <summary>Gets the underlying SPDX diagnostics from reading the field or checking the parsed expression's budgets.</summary>
        public ImmutableArray<SpdxDiagnostic> Diagnostics { get; internal init; } = [];
        internal FindingProjection? Projection { get; init; }
    }
    /// <summary>Evidence for a schema 2 policy rewrite in the finding's original source coordinates.</summary>
    /// <param name="OriginalTerm">Original term in canonical catalogue casing where known. The finding retains the raw spelling.</param>
    /// <param name="RuleSource">Canonical exact alias key in the identified policy snapshot.</param>
    /// <param name="RuleTarget">Canonical target configured for the key.</param>
    /// <param name="EffectiveTerm">Term used by the policy, or null when the rewrite would stack two exceptions.</param>
    /// <param name="OriginalLicenseIsDeprecated">Whether the original left license is deprecated in the catalogue.</param>
    public sealed record ComplianceTermAlias(string OriginalTerm, string RuleSource, string RuleTarget, string? EffectiveTerm,
        bool OriginalLicenseIsDeprecated);
    /// <summary>Reference lookup and exact-definition approval evidence.</summary>
    /// <param name="SourceDocument">Supplied local scope, if any.</param>
    /// <param name="TargetDocument">Resolved target document identity, if known.</param>
    /// <param name="LicenseId">The complete local LicenseRef identifier.</param>
    /// <param name="Status">Native resolution outcome, or null when no scope was available.</param>
    /// <param name="Sha256">Digest of the original definition bytes, on successful resolution.</param>
    /// <param name="Approved">Whether the definition matched a configured approval.</param>
    public sealed record ReferenceFinding(string? SourceDocument, string? TargetDocument, string LicenseId,
        SpdxReferenceResolutionStatus? Status, string? Sha256, bool Approved);
    /// <summary>Evidence used to evaluate a notice obligation.</summary>
    /// <param name="Delivery">The inventory label, if supplied.</param>
    /// <param name="File">Configured relative notice path.</param>
    /// <param name="ExpectedSha256">Configured digest.</param>
    /// <param name="ObservedSha256">Supplied digest, if available.</param>
    /// <param name="InventoryComplete">Whether the caller asserted the inventory is complete.</param>
    public sealed record NoticeFinding(string? Delivery, string File, string ExpectedSha256,
        string? ObservedSha256, bool InventoryComplete);
    /// <summary>The result of checking one exact-term notice requirement against the supplied delivery.</summary>
    /// <param name="ConfiguredTerm">Canonical exact term listed by the requirement in the policy.</param>
    /// <param name="EffectiveTerm">Canonical exact term used after applying any policy alias.</param>
    /// <param name="Notice">Required file and digest, delivery identity and observed inventory evidence.</param>
    /// <param name="Status">One of NoticeVerified, NoticeMissing, NoticeMismatch or NoticeUnverified.</param>
    public sealed record NoticeRequirementFinding(string ConfiguredTerm, string EffectiveTerm, NoticeFinding Notice, ComplianceReason Status);
    /// <summary>Evidence used to evaluate a named ownership rule.</summary>
    /// <param name="PackageIdentity">Supplied versioned package identity, if available.</param>
    /// <param name="Name">Original declaration, including punctuation and hyphenation.</param>
    /// <param name="ExpectedOwner">The owner required by policy.</param>
    /// <param name="ObservedOwner">The independently supplied owner, if available.</param>
    public sealed record OwnershipFinding(string? PackageIdentity, string Name, string ExpectedOwner, string? ObservedOwner);
    /// <summary>Identity of the exact versioned policy snapshot.</summary>
    /// <param name="Id">Caller-assigned policy identifier.</param>
    /// <param name="SchemaVersion">Policy schema version.</param>
    /// <param name="Sha256">Digest over the original UTF-8 policy bytes.</param>
    /// <param name="CatalogSha256">Digest of the separately pinned correction catalog, when configured.</param>
    public sealed record CompliancePolicyIdentity(string Id, int SchemaVersion, string Sha256, string? CatalogSha256);
    /// <summary>The evaluation of one license field in original source coordinates.</summary>
    /// <remarks>The default <c>System.Text.Json</c> converter supports serialization. Deserialization of an otherwise
    /// valid JSON object throws <see cref="NotSupportedException"/>.
    /// Evaluate the original inputs again to obtain an evaluation.</remarks>
    /// <param name="Policy">Exact policy identity.</param>
    /// <param name="Profile">Requested profile name.</param>
    /// <param name="SourceText">Original decoded string for the finding tree, when available.</param>
    /// <param name="Finding">Decision and explanation.</param>
    /// <param name="IsComplete">False if a resource limit prevented complete evaluation.</param>
    public sealed record ComplianceEvaluation(CompliancePolicyIdentity Policy, string Profile, string? SourceText,
        ComplianceFinding Finding, bool IsComplete) : IJsonOnDeserialized {
        void IJsonOnDeserialized.OnDeserialized() {
            ResultJson.RejectDeserialization();
        }
        /// <summary>Gets the matched schema 2 profile name, which together with <see cref="Policy"/> identifies
        /// the effective rules. Null indicates a missing profile or the legacy schema 1 result contract.</summary>
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? EffectiveProfile => PolicyProjection?.EffectiveProfile;
        /// <summary>Gets the identity of the embedded SPDX registry used for license lookups in Compliance.</summary>
        /// <remarks>Project this property explicitly when exporting the registry identity. The evaluation's JSON shape is unchanged.</remarks>
        [JsonIgnore]
        public SpdxRegistryIdentity RegistryIdentity => SpdxLicenseRegistry.Default.Identity;
        /// <summary>Gets the original source key for the finding tree when the evaluation identifies one.
        /// In CycloneDX this is a JSON Pointer. A component or collection can carry the decisive cause while
        /// the enclosed tree uses the string at this key.</summary>
        [JsonIgnore]
        public string? SourceKey => MatchingProjection?.SourceKey;
        /// <summary>Gets the original source key for action coordinates when projection is eligible and the source has a key.</summary>
        [JsonIgnore]
        public string? ActionSourceKey => AreActionsSuppressed ? null : MatchingProjection?.ActionSourceKey;
        /// <summary>Gets the original string for action coordinates when projection is eligible and the string is available.</summary>
        [JsonIgnore]
        public string? ActionSourceText => AreActionsSuppressed ? null :
            MatchingProjection is { } projection ? projection.ActionSourceText : SourceText;
        /// <summary>Gets the finding used to project actions, or null when projection is suppressed.</summary>
        [JsonIgnore]
        public ComplianceFinding? ActionFinding => AreActionsSuppressed ? null : MatchingProjection?.ActionFinding ?? Finding;
        /// <summary>Gets whether incomplete work, a blocking finding or a mismatch with the finding's original inputs
        /// prevents action projection. An eligible finding can still have no actions.</summary>
        [JsonIgnore]
        public bool AreActionsSuppressed => ActionProjection.IsSuppressed(this);
        FindingProjection? PolicyProjection => Finding.Projection is { } projection &&
            projection.Policy == Policy && projection.Profile == Profile ? projection : null;
        internal FindingProjection? MatchingProjection => PolicyProjection is { } projection &&
            projection.SourceText == SourceText && projection.Decision == Finding.Decision &&
            projection.Reason == Finding.Reason ? projection : null;
        internal ComplianceEvaluation WithProjection(ComplianceFinding finding, string? effectiveProfile, string? sourceKey = null,
            DecisionFact? actions = null, bool suppressActions = false) {
            string? actionSourceText = actions is null ? SourceText : actions.SourceText;
            string? actionSourceKey = actionSourceText is null ? null : actions?.Key ?? sourceKey;
            var actionFinding = ReferenceEquals(actions?.Finding, finding) ? null : actions?.Finding;
            var projection = new FindingProjection(Policy, Profile, effectiveProfile, SourceText, sourceKey, IsComplete,
                finding.Decision, finding.Reason, suppressActions, actionSourceKey, actionSourceText, actionFinding);
            return this with { Finding = finding with { Projection = projection } };
        }
        /// <summary>Projects known policy steps from <see cref="ActionFinding"/>. The decision, blocking evidence and
        /// completion status remain on this evaluation. The projection acquires no external evidence.</summary>
        /// <remarks>Reconstructing an evaluation with its original finding and inputs retains the finding's projection.
        /// Replacing the finding uses the replacement's evidence. Changing the text does not relocate the original
        /// spans. A caller-created record represents the supplied values and does not verify them against a policy.</remarks>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceActionSummary GetActionSummary(CancellationToken cancellationToken = default) {
            return ActionProjection.Project(this, cancellationToken);
        }
    }
    sealed record FindingProjection(CompliancePolicyIdentity Policy, string Profile, string? EffectiveProfile,
        string? SourceText, string? SourceKey, bool WasComplete, ComplianceDecision Decision, ComplianceReason Reason,
        bool SuppressActions, string? ActionSourceKey, string? ActionSourceText, ComplianceFinding? ActionFinding);
}
