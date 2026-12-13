using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>A policy load failure with a stable category and an actionable message.</summary>
    public sealed class CompliancePolicyException : FormatException {
        internal CompliancePolicyException(CompliancePolicyError error, string message, Exception? inner = null)
            : base(message, inner) {
            Error = error;
        }
        /// <summary>Gets the category of the failure.</summary>
        public CompliancePolicyError Error { get; }
    }
    /// <summary>Categories of policy and catalog load failures.</summary>
    public enum CompliancePolicyError {
        /// <summary>The policy JSON or rules are invalid.</summary>
        InvalidPolicy,
        /// <summary>The catalog input and policy settings are inconsistent.</summary>
        CatalogRequired,
        /// <summary>The acquired catalog bytes do not match the configured pin.</summary>
        CatalogPinMismatch,
        /// <summary>The pinned catalog has invalid JSON or rules.</summary>
        InvalidCatalog,
        /// <summary>A stream exceeded the configured byte budget.</summary>
        InputLimit
    }
    /// <summary>An immutable distribution policy, optionally bound to a pinned correction catalog.</summary>
    public sealed class CompliancePolicy {
        const int LegacySchema = 1;
        internal const int ExtendedSchema = 2;
        const int MaxSupportedExpressionCharacters = 65_536;
        static readonly JsonSerializerOptions JsonOptions = new() {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        };
        CompliancePolicy(CompliancePolicyIdentity identity, PolicyRules rules, CorrectionProperties? markers,
            FrozenDictionary<string, CorrectionProperties> markersByKind,
            CorrectionCatalog? catalog, int maxCharacters, ComplianceLicensePreferences preferences, bool verifyConclusions) {
            Identity = identity;
            Rules = rules;
            Markers = markers;
            MarkersByKind = markersByKind;
            Catalog = catalog;
            PreferredLicenses = preferences;
            VerifyConclusions = verifyConclusions;
            ParseOptions = new() { MaxInputLength = maxCharacters };
        }
        /// <summary>Gets the identity of the exact policy and optional catalog bytes.</summary>
        public CompliancePolicyIdentity Identity { get; }
        /// <summary>Gets the ranking of the default profile for new single-license recommendations.</summary>
        public ComplianceLicensePreferences PreferredLicenses { get; }
        /// <summary>Gets whether CycloneDX defaults to accepting eligible unique conclusions and checking all license evidence for presence bans.</summary>
        public bool VerifyConclusions { get; }
        /// <summary>Returns the validated named license groups in their original policy order.</summary>
        /// <remarks>Repeated calls return the same immutable snapshot. An omitted or empty list yields an empty array.</remarks>
        public ImmutableArray<ComplianceNamedLicenseRule> GetNamedLicenseRules() {
            return Rules.NamedLicenseRules;
        }
        internal PolicyRules Rules { get; }
        internal CorrectionProperties? Markers { get; }
        internal FrozenDictionary<string, CorrectionProperties> MarkersByKind { get; }
        internal CorrectionCatalog? Catalog { get; }
        internal SpdxParseOptions ParseOptions { get; }
        /// <summary>Checks an asserted correction against the exact pinned catalog and an independent subject.
        /// The result describes provenance and applicability. Evaluate distribution policy separately.
        /// The legacy NuGet selector path is available through <see cref="CycloneDxComplianceAnalyzer"/>.</summary>
        /// <remarks>Schema 2 catalogs containing only non-NuGet rules can be pinned without CycloneDX claim markers.</remarks>
        public CorrectionFinding VerifyCorrection(CorrectionAssertion assertion, TrustedCorrectionSubject? subject = null,
            CancellationToken cancellationToken = default) {
            return VerifyCorrection(assertion, subject, cancellationToken, null);
        }
        internal CorrectionFinding VerifyCorrection(CorrectionAssertion assertion, TrustedCorrectionSubject? subject,
            CancellationToken cancellationToken, EvidenceBudget? budget) {
            ArgumentNullException.ThrowIfNull(assertion);
            ArgumentException.ThrowIfNullOrWhiteSpace(assertion.ArtifactKind);
            cancellationToken.ThrowIfCancellationRequested();
            return Catalog is { } catalog ? catalog.Check(assertion, subject, cancellationToken, budget)
                : new(assertion.Id, assertion.Source, CorrectionStatus.Unverified, null) {
                    ArtifactKind = assertion.ArtifactKind,
                    Applicability = CorrectionApplicability.NotChecked
                };
        }
        /// <summary>Loads schema version 1 or 2 from UTF-8 JSON and verifies any pinned catalog before parsing its rules.
        /// Both streams start at their current positions, remain open and may be non-seekable.</summary>
        /// <exception cref="CompliancePolicyException">Invalid configuration or catalog, mismatched pin or exceeded byte limit.</exception>
        /// <exception cref="IOException">A supplied stream could not be read.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static CompliancePolicy Load(Stream policy, Stream? correctionCatalog = null, ComplianceLimits? limits = null,
            CancellationToken cancellationToken = default) {
            limits ??= new();
            limits.Validate();
            var bytes = Acquire(policy, limits, "policy", cancellationToken);
            PolicyInput data;
            try {
                using(var json = Input.Parse(bytes, limits.MaxJsonDepth, cancellationToken)) {
                    var root = json.RootElement;
                    data = root.Deserialize<PolicyInput>(JsonOptions) ??
                        throw Invalid("The policy root must be an object.");
                    if(data.SchemaVersion is not LegacySchema and not ExtendedSchema)
                        throw Invalid($"schemaVersion must be {LegacySchema} or {ExtendedSchema}.");
                    var preferenceKind = root.Get("preferredLicenses").ValueKind;
                    if(preferenceKind != JsonValueKind.Undefined) {
                        if(data.SchemaVersion != ExtendedSchema)
                            throw Invalid("preferredLicenses requires schemaVersion 2.");
                        if(preferenceKind != JsonValueKind.Array)
                            throw Invalid("preferredLicenses must be an array.");
                    }
                    var verificationKind = root.Get("verifyConclusions").ValueKind;
                    if(verificationKind != JsonValueKind.Undefined) {
                        if(data.SchemaVersion != ExtendedSchema)
                            throw Invalid("verifyConclusions requires schemaVersion 2.");
                        if(verificationKind is not (JsonValueKind.True or JsonValueKind.False))
                            throw Invalid("verifyConclusions must be a Boolean.");
                    }
                    RequireExtendedCollection(root, data.SchemaVersion, "termAliases", JsonValueKind.Object);
                    RequireExtendedCollection(root, data.SchemaVersion, "termCategories", JsonValueKind.Object);
                    RequireExtendedCollection(root, data.SchemaVersion, "globalProhibitions", JsonValueKind.Array);
                    RequireExtendedCollection(root, data.SchemaVersion, "notices", JsonValueKind.Array);
                    RequireExtendedCollection(root, data.SchemaVersion, "correctionPropertiesByKind", JsonValueKind.Object);
                }
            }
            catch(InputDepthException exception) {
                const string message = "The policy exceeds the configured JSON depth limit.";
                throw new CompliancePolicyException(CompliancePolicyError.InputLimit, message, exception);
            }
            catch(JsonException exception) {
                const string message = "Invalid policy JSON.";
                throw new CompliancePolicyException(CompliancePolicyError.InvalidPolicy, $"{message} {exception.Message}", exception);
            }
            cancellationToken.ThrowIfCancellationRequested();
            string id = RequiredText(data.Id, "id");
            int maxCharacters = data.MaxExpressionCharacters ?? MaxSupportedExpressionCharacters;
            if(maxCharacters is < 1 or > MaxSupportedExpressionCharacters)
                throw Invalid($"maxExpressionCharacters must be between 1 and {MaxSupportedExpressionCharacters}.");
            if((data.CorrectionCatalog is null) != (correctionCatalog is null))
                throw new CompliancePolicyException(CompliancePolicyError.CatalogRequired,
                    "Supply a catalog stream exactly when the policy declares correctionCatalog.");
            var markers = ReadMarkers(data.CorrectionProperties, "correctionProperties");
            var markersByKind = ReadMarkersByKind(data.CorrectionPropertiesByKind, cancellationToken);
            var rules = new PolicyRules(data, markers, limits, JsonOptions, cancellationToken);
            CorrectionCatalog? catalog = null;
            if(correctionCatalog is not null && data.CorrectionCatalog is { } pin) {
                bool hasMarkers = markers is not null || markersByKind.Count != 0;
                if(!hasMarkers && data.SchemaVersion == LegacySchema)
                    throw Invalid("correctionCatalog requires correctionProperties or correctionPropertiesByKind.");
                if(!Input.IsDigest(pin.Sha256))
                    throw Invalid("correctionCatalog.sha256 must contain 64 hexadecimal digits.");
                string source = RequiredText(pin.Source, "correctionCatalog.source");
                var catalogBytes = Acquire(correctionCatalog, limits, "correction catalog", cancellationToken);
                string digest = Input.Digest(catalogBytes.Span, cancellationToken);
                if(!string.Equals(digest, pin.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new CompliancePolicyException(CompliancePolicyError.CatalogPinMismatch,
                        $"Correction catalog SHA-256 mismatch. Expected {pin.Sha256}, got {digest}.");
                catalog = CorrectionCatalog.Load(catalogBytes, limits.MaxJsonDepth, source, digest,
                    data.SchemaVersion == ExtendedSchema, cancellationToken);
                if(!hasMarkers && catalog.HasNuGetRules)
                    throw Invalid("NuGet correction rules require correctionProperties or correctionPropertiesByKind.");
            }
            string policyDigest = Input.Digest(bytes.Span, cancellationToken);
            var identity = new CompliancePolicyIdentity(id, data.SchemaVersion, policyDigest, catalog?.Digest);
            return new(identity, rules, markers, markersByKind, catalog, maxCharacters, rules.Profiles["default"].Preferences,
                data.VerifyConclusions == true);
        }
        static void RequireExtendedCollection(JsonElement root, int schema, string name, JsonValueKind expected) {
            var kind = root.Get(name).ValueKind;
            if(kind == JsonValueKind.Undefined)
                return;
            if(schema != ExtendedSchema)
                throw Invalid($"{name} requires schemaVersion 2.");
            if(kind != expected)
                throw Invalid($"{name} must be {(expected == JsonValueKind.Object ? "an object" : "an array")}.");
        }
        static ReadOnlyMemory<byte> Acquire(Stream stream, ComplianceLimits limits, string input, CancellationToken token) {
            try {
                return Input.Read(stream, limits.MaxInputBytes, token);
            }
            catch(InputLimitException exception) {
                const string message = "Input exceeds the configured byte limit.";
                throw new CompliancePolicyException(CompliancePolicyError.InputLimit, $"{message} Input: {input}.", exception);
            }
        }
        static FrozenDictionary<string, CorrectionProperties> ReadMarkersByKind(Dictionary<string, CorrectionProperties?>? input,
            CancellationToken token) {
            if(input is null)
                return FrozenDictionary<string, CorrectionProperties>.Empty;
            var markers = new Dictionary<string, CorrectionProperties>(StringComparer.Ordinal);
            foreach(var (kind, properties) in input) {
                token.ThrowIfCancellationRequested();
                RequiredText(kind, "correctionPropertiesByKind key");
                if(kind == CorrectionCatalog.NuGetKind || properties is null)
                    throw Invalid("Each correctionPropertiesByKind value requires markers for a kind other than nuget.");
                markers.Add(kind, ReadMarkers(properties, $"correctionPropertiesByKind.{kind}")!);
            }
            return markers.ToFrozenDictionary(StringComparer.Ordinal);
        }
        static CorrectionProperties? ReadMarkers(CorrectionProperties? properties, string field) {
            if(properties is null)
                return null;
            string id = RequiredText(properties.Id, $"{field}.id");
            string source = RequiredText(properties.Source, $"{field}.source");
            if(id == source)
                throw Invalid($"{field}.id and .source must be distinct.");
            return properties;
        }
        internal static string RequiredText(string? text, string field) {
            if(string.IsNullOrWhiteSpace(text) || text != text.Trim())
                throw Invalid($"{field} must be a nonempty string without outer whitespace.");
            return text;
        }
        internal static CompliancePolicyException Invalid(string message) {
            return new(CompliancePolicyError.InvalidPolicy, message);
        }
    }
    sealed record PolicyInput(int SchemaVersion, string? Id, string?[]? Allow, string?[]? Deny,
        string?[]? AllowExactPairs, string?[]? DenyExactPairs, NoticeRule? Notice, int? MaxExpressionCharacters,
        ReferenceApproval?[]? ReferenceApprovals, Dictionary<string, JsonElement>? Profiles, NamedRule?[]? NamedLicenses,
        CorrectionProperties? CorrectionProperties, CatalogPin? CorrectionCatalog, PendingCorrection?[]? PendingCorrections,
        string?[]? PreferredLicenses, bool? VerifyConclusions, Dictionary<string, string?>? TermAliases,
        Dictionary<string, string?[]?>? TermCategories, string?[]? GlobalProhibitions, NoticeInput?[]? Notices,
        Dictionary<string, CorrectionProperties?>? CorrectionPropertiesByKind);
    sealed record NoticeRule(string License, string File, string Sha256);
    sealed record ReferenceApproval(string Document, string Id, string Sha256);
    sealed record NamedRule(string?[]? Names, string? Owner, string? License);
    sealed record CorrectionProperties(string Id, string Source);
    sealed record CatalogPin(string Sha256, string Source);
    sealed record PendingCorrection(string Package, string License, string Id);
    sealed class PolicyRules {
        readonly FrozenSet<(string Document, string Id, string Sha256)> approvals;
        readonly FrozenDictionary<string, int> nameRuleIndexes;
        internal PolicyRules(PolicyInput policy, CorrectionProperties? markers, ComplianceLimits limits,
            JsonSerializerOptions json, CancellationToken token) {
            Terms = new(policy, limits.MaxCategoryMemberships, token);
            Profiles = PolicyProfile.Read(policy, Terms, limits, json, token);
            GlobalProhibitions = PolicyProfile.ReadPresence(policy.GlobalProhibitions, true, "globalProhibitions", token);
            approvals = ReadApprovals(policy.ReferenceApprovals, token);
            (NamedLicenseRules, nameRuleIndexes) = ReadNames(policy.NamedLicenses, token);
            Pending = ReadPending(policy.PendingCorrections, markers, token);
        }
        internal PolicyTerms Terms { get; }
        internal FrozenDictionary<string, PolicyProfile> Profiles { get; }
        internal FrozenDictionary<PolicyTerm, string> GlobalProhibitions { get; }
        internal ImmutableArray<ComplianceNamedLicenseRule> NamedLicenseRules { get; }
        internal FrozenDictionary<(string Package, string License, string Id), PendingCorrection> Pending { get; }
        internal PolicyProfile? GetProfile(string? name) {
            return name is null ? null : Profiles.GetValueOrDefault(name);
        }
        internal bool Approves(string document, string id, string digest) {
            return approvals.Contains((document, id, digest));
        }
        internal ComplianceNamedLicenseRule? FindNamedLicenseRule(string name) {
            return nameRuleIndexes.TryGetValue(name, out int index) ? NamedLicenseRules[index] : null;
        }
        static FrozenSet<(string, string, string)> ReadApprovals(ReferenceApproval?[]? input, CancellationToken token) {
            var approvals = new HashSet<(string, string, string)>();
            foreach(var approval in input ?? []) {
                token.ThrowIfCancellationRequested();
                if(approval is null)
                    throw CompliancePolicy.Invalid("referenceApprovals contains a null entry.");
                string document = CompliancePolicy.RequiredText(approval.Document, "referenceApprovals.document");
                string id = CompliancePolicy.RequiredText(approval.Id, "referenceApprovals.id");
                if(SpdxExpressionParser.Parse(id, cancellationToken: token).Expression?.Root is not SpdxReferenceExpression { DocumentId: null } ||
                    !Input.IsDigest(approval.Sha256) || !approvals.Add((document, id, approval.Sha256.ToLowerInvariant())))
                    throw CompliancePolicy.Invalid($"Invalid or duplicate reference approval for {document}/{id}.");
            }
            return approvals.ToFrozenSet();
        }
        static (ImmutableArray<ComplianceNamedLicenseRule> Rules, FrozenDictionary<string, int> Indexes) ReadNames(
            NamedRule?[]? input, CancellationToken token) {
            if(input is not { Length: > 0 })
                return (ImmutableArray<ComplianceNamedLicenseRule>.Empty, FrozenDictionary<string, int>.Empty);
            var rules = ImmutableArray.CreateBuilder<ComplianceNamedLicenseRule>(input.Length);
            var indexes = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach(var rule in input) {
                token.ThrowIfCancellationRequested();
                if(rule?.Names is not { Length: > 0 } || (rule.Owner is not null && rule.License is not null))
                    throw CompliancePolicy.Invalid("Each namedLicenses rule requires names and at most one of owner or license.");
                string? owner = rule.Owner is null ? null : CompliancePolicy.RequiredText(rule.Owner, "namedLicenses.owner");
                string? license = rule.License is null ? null : License(rule.License, "namedLicenses.license", token);
                int index = rules.Count;
                var spellings = ImmutableArray.CreateBuilder<string>(rule.Names.Length);
                foreach(string? item in rule.Names) {
                    token.ThrowIfCancellationRequested();
                    string name = CompliancePolicy.RequiredText(item, "namedLicenses.names");
                    if(!indexes.TryAdd(name, index))
                        throw CompliancePolicy.Invalid($"Duplicate named license alias '{name}'.");
                    spellings.Add(name);
                }
                rules.Add(new(spellings.MoveToImmutable(), rule.License, license, owner));
            }
            return (rules.MoveToImmutable(), indexes.ToFrozenDictionary(StringComparer.Ordinal));
        }
        static FrozenDictionary<(string, string, string), PendingCorrection> ReadPending(
            PendingCorrection?[]? input, CorrectionProperties? markers, CancellationToken token) {
            var pending = new Dictionary<(string, string, string), PendingCorrection>();
            foreach(var rule in input ?? []) {
                token.ThrowIfCancellationRequested();
                if(rule is null || markers is null || !PackageIdentity.IsVersionedNuGetPurl(rule.Package))
                    throw CompliancePolicy.Invalid("pendingCorrections requires correctionProperties and a versioned NuGet package.");
                string id = CompliancePolicy.RequiredText(rule.Id, "pendingCorrections.id");
                string license = License(rule.License, "pendingCorrections.license", token);
                if(!pending.TryAdd((rule.Package, license, id), rule))
                    throw CompliancePolicy.Invalid($"Duplicate pending correction for {rule.Package}/{id}.");
            }
            return pending.ToFrozenDictionary();
        }
        static string License(string? term, string field, CancellationToken token) {
            return PolicyTerm.ReadKind(term, field, false, token).License;
        }
    }
}
