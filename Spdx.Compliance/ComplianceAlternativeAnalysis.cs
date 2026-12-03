using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceRouteAvailability;
using static Spdx.Compliance.ComplianceRouteParticipation;

namespace Spdx.Compliance {
    /// <summary>Local or whole-expression availability under the evaluated evidence.</summary>
    public enum ComplianceRouteAvailability {
        /// <summary>No route can allow distribution with choices or the known pending conditions alone.</summary>
        Unavailable,
        /// <summary>A route has pending policy evidence beyond recording choices.</summary>
        RequiresEvidence,
        /// <summary>At least one route allows distribution once its OR choices are recorded.</summary>
        Available
    }
    /// <summary>Structural participation of a finding under the supplied selections.</summary>
    public enum ComplianceRouteParticipation {
        /// <summary>The finding lies on the current route.</summary>
        Active,
        /// <summary>The finding depends on at least one still-open enclosing choice.</summary>
        Contingent,
        /// <summary>A supplied choice excludes the finding from the remaining routes.</summary>
        Discarded
    }
    /// <summary>One original finding with its local route availability and original child order.</summary>
    public sealed class ComplianceAlternativeNode {
        internal ComplianceAlternativeNode(ComplianceFinding finding, ComplianceRouteAvailability availability,
            ComplianceRouteParticipation participation, ImmutableArray<ComplianceAlternativeNode> children) {
            Finding = finding;
            Availability = availability;
            Participation = participation;
            Children = children;
        }
        /// <summary>Gets the underlying decision, original span and any policy evidence or pending condition.</summary>
        public ComplianceFinding Finding { get; }
        /// <summary>Gets the availability in this subtree, independently of ancestors and global blockers.</summary>
        public ComplianceRouteAvailability Availability { get; }
        /// <summary>Gets this occurrence's participation given its ancestor choices.</summary>
        public ComplianceRouteParticipation Participation { get; }
        /// <summary>Gets projected children, including discarded and unresolved alternatives.</summary>
        public ImmutableArray<ComplianceAlternativeNode> Children { get; }
    }
    /// <summary>An exact batch verified to allow distribution under the analysis's original policy and evidence.</summary>
    public sealed class ComplianceAllowedRoute {
        internal ComplianceAllowedRoute(OrSelectionSet selections, OrSelectionApplication residual, ComplianceEvaluation replay) {
            Selections = selections;
            Residual = residual;
            ReplayEvaluation = replay;
        }
        /// <summary>Gets all choices required for this route, including any previously supplied choices.</summary>
        public OrSelectionSet Selections { get; }
        /// <summary>Gets the residual view, with occurrence coordinates in the original declaration.</summary>
        public OrSelectionApplication Residual { get; }
        /// <summary>Gets the complete Allow obtained by replaying the batch.</summary>
        public ComplianceEvaluation ReplayEvaluation { get; }
    }
    /// <summary>Outcome of requesting a ranked single-license recommendation.</summary>
    public enum ComplianceRecommendationStatus {
        /// <summary>An eligible ranked ID and exact replayed route were found.</summary>
        Recommended,
        /// <summary>The evaluation could not finish within its limits.</summary>
        Incomplete,
        /// <summary>The ordinary evaluation blocks a fully eligible route or could not admit the declaration.</summary>
        Blocked,
        /// <summary>The caller already supplied a selection input, including a possible empty batch.</summary>
        SelectionSupplied,
        /// <summary>The declaration has no remaining OR to choose.</summary>
        NoOpenChoice,
        /// <summary>The effective ranking is empty.</summary>
        Disabled,
        /// <summary>No complete Allow route reduces to one ordinary license ID.</summary>
        NoEligibleLicense,
        /// <summary>Eligible ordinary IDs exist, but none appear in the effective ranking.</summary>
        NoMatchingRank,
        /// <summary>The candidate could not be verified by replay.</summary>
        ReplayRejected
    }
    /// <summary>A ranked recommendation for one original license occurrence and its exact choices.</summary>
    public sealed class ComplianceLicenseRecommendation {
        internal ComplianceLicenseRecommendation(string licenseId, int rank, ComplianceFinding occurrence, ComplianceAllowedRoute route) {
            LicenseId = licenseId;
            Rank = rank;
            Occurrence = occurrence;
            Route = route;
        }
        /// <summary>Gets the canonical SPDX license ID.</summary>
        public string LicenseId { get; }
        /// <summary>Gets the zero-based rank in the effective ordering.</summary>
        public int Rank { get; }
        /// <summary>Gets the original license occurrence, including its UTF-16 span.</summary>
        public ComplianceFinding Occurrence { get; }
        /// <summary>Gets the verified route, with the exact selection batch to persist or replay.</summary>
        public ComplianceAllowedRoute Route { get; }
    }
    /// <summary>The outcome of ranking alternatives and the ordering actually used.</summary>
    public sealed class ComplianceRecommendationResult {
        internal ComplianceRecommendationResult(ComplianceRecommendationStatus status, ComplianceLicensePreferences preferences,
            ComplianceLicenseRecommendation? recommendation = null) {
            Status = status;
            Preferences = preferences;
            Recommendation = recommendation;
        }
        /// <summary>Gets the recommendation status, including the reason when no suggestion is available.</summary>
        public ComplianceRecommendationStatus Status { get; }
        /// <summary>Gets the effective ranking used for this query.</summary>
        public ComplianceLicensePreferences Preferences { get; }
        /// <summary>Gets the suggestion when a ranked route was verified.</summary>
        public ComplianceLicenseRecommendation? Recommendation { get; }
    }
    /// <summary>Policy availability over a single prospective declaration and its evaluated finding tree.</summary>
    public sealed class ComplianceAlternativeAnalysis {
        readonly SpdxParsedExpression? syntax;
        readonly CompliancePolicy policy;
        readonly ComplianceContext context;
        readonly bool profileConfigured;
        readonly ComplianceFinding? admissionFailure;
        internal ComplianceAlternativeAnalysis(ComplianceEvaluation evaluation, SpdxParsedExpression? syntax,
            CompliancePolicy policy, ComplianceContext context, bool profileConfigured, CancellationToken token) {
            Evaluation = evaluation;
            this.syntax = syntax;
            this.policy = policy;
            this.context = context;
            this.profileConfigured = profileConfigured;
            var finding = evaluation.Finding;
            bool blocked = finding.Reason == ComplianceReason.ProhibitedPresence;
            if(blocked)
                finding = finding.Children[0];
            bool hasOpenChoices = false;
            if(syntax is not null && evaluation.IsComplete && finding.Kind is not null &&
                finding.Decision is not ComplianceDecision.Invalid and not ComplianceDecision.Unknown)
                Root = AlternativeProjection.Build(finding, Active, token, ref hasOpenChoices);
            else
                admissionFailure = finding;
            HasOpenChoices = hasOpenChoices;
            Availability = blocked ? Unavailable : Root?.Availability ?? Unavailable;
            token.ThrowIfCancellationRequested();
        }
        /// <summary>Gets the original policy decision and evidence before any proposed choices.</summary>
        public ComplianceEvaluation Evaluation { get; }
        /// <summary>Gets the paired catalogue identity used by the policy evaluator.</summary>
        public SpdxRegistryIdentity Registry => SpdxLicenseRegistry.Default.Identity;
        /// <summary>Gets local alternatives for an admitted expression with valid bindings, when available.</summary>
        public ComplianceAlternativeNode? Root { get; }
        /// <summary>Gets overall availability, including global presence rules.</summary>
        public ComplianceRouteAvailability Availability { get; }
        /// <summary>Gets whether the tree contains an open OR outside discarded branches.</summary>
        public bool HasOpenChoices { get; }
        /// <summary>Explains residual classified occurrences after accepted choices and local availability are applied.</summary>
        /// <remarks>The result preserves the original evaluation. A complete projection can have zero review groups.
        /// An unavailable or incomplete projection returns issues without partial groups, occurrences or choices.</remarks>
        /// <exception cref="System.ArgumentException">A comparison category ID is null, empty, padded or duplicated.</exception>
        /// <exception cref="System.ArgumentOutOfRangeException">A review budget is less than one.</exception>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceReviewAnalysis GetReviewConcerns(ComplianceReviewOptions? options = null,
            CancellationToken cancellationToken = default) {
            var snapshot = ReviewProjection.SnapshotOptions(options ?? new(), cancellationToken, out var ignored);
            if(Root is not { } root)
                return ExplainFailedReviewAdmission(snapshot, cancellationToken);
            return ReviewProjection.Build(this, syntax!, root, policy.Rules.Terms, snapshot, ignored, cancellationToken);
        }
        ComplianceReviewAnalysis ExplainFailedReviewAdmission(ComplianceReviewOptions options, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            var issues = ImmutableArray.CreateBuilder<ComplianceReviewIssue>();
            var finding = admissionFailure!;
            if(finding is { Kind: null, Reason: ComplianceReason.SelectionMismatch }) {
                // A rejected field-level selection can enclose an independently unadmitted declaration.
                issues.Add(AdmissionIssue(finding));
                finding = finding.Children[0];
                if(finding.Kind is null)
                    issues.Add(AdmissionIssue(finding));
            }
            else {
                // Only groups enclosing the legacy choice copy its mismatch. Attribute it to the choice itself.
                while(finding is { Kind: SpdxExpressionKind.Group, Reason: ComplianceReason.SelectionMismatch }) {
                    token.ThrowIfCancellationRequested();
                    finding = finding.Children[0];
                }
                issues.Add(AdmissionIssue(finding));
            }
            // Text admission and parsed limits can end before a known missing profile has a finding.
            if(!profileConfigured && finding.Reason != ComplianceReason.ProfileUnconfigured)
                issues.Add(new(ComplianceReviewIssueKind.Evaluation, ComplianceReason.ProfileUnconfigured, null, null));
            var status = Evaluation.IsComplete ? ComplianceReviewStatus.Unavailable : ComplianceReviewStatus.Incomplete;
            token.ThrowIfCancellationRequested();
            return new(this, options, status, issues.ToImmutable(), [], [], []);
        }
        static ComplianceReviewIssue AdmissionIssue(ComplianceFinding finding) {
            var span = finding.Diagnostics.IsEmpty ? finding.Span : finding.Diagnostics[0].Span;
            return new(ComplianceReviewIssueKind.Evaluation, finding.Reason, finding, span);
        }
        /// <summary>Projects occurrence categories and summarizes the requested universe of remaining routes.</summary>
        /// <remarks>Defaults to all structural routes. Category rules never change a finding or authorize distribution.
        /// A rejected choice leaves the admitted occurrences available for inspection without a whole-expression route summary.</remarks>
        /// <exception cref="System.ArgumentException">A comparison category ID is empty, padded or duplicated.</exception>
        /// <exception cref="System.ArgumentOutOfRangeException">The route scope is unknown.</exception>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceCategoryAnalysis GetCategoryAnalysis(ComplianceCategoryOptions? options = null,
            CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            var admitted = syntax;
            bool complete = Evaluation.IsComplete;
            if(!profileConfigured && admitted is null) {
                var field = SpdxLicenseFieldReader.Read(Evaluation.SourceText, policy.ParseOptions, cancellationToken);
                admitted = field.Expression;
                complete = field.Kind != SpdxLicenseFieldKind.LimitExceeded;
            }
            if(Root is null && admitted is not null &&
                SpdxExpressionParser.CheckLimits(admitted, policy.ParseOptions, cancellationToken) is not null) {
                admitted = null;
                complete = false;
            }
            bool bindingsUsable = Root is not null;
            IReadOnlyDictionary<(int, int), int>? structuralChoices = null;
            if(!profileConfigured && admitted is not null) {
                if(context.OrSelections is { } exact && context.SelectedBranch is null) {
                    structuralChoices = exact.Bind(admitted, cancellationToken);
                    bindingsUsable = structuralChoices is not null;
                }
                else if(context.OrSelections is null) {
                    if(context.SelectedBranch is null)
                        bindingsUsable = true;
                    else if(OrSelectionSet.FindLegacyChoice(admitted, context.SelectedBranch, cancellationToken) is { } choice) {
                        structuralChoices = new Dictionary<(int, int), int> { [(choice.Start, choice.Length)] = choice.OperandIndex };
                        bindingsUsable = true;
                    }
                }
            }
            return CategoryProjection.Build(this, admitted, policy.Rules.Terms, options ?? new(), structuralChoices, bindingsUsable,
                complete, cancellationToken);
        }
        /// <summary>Returns a verified route by taking the first fully available child at each open OR.</summary>
        /// <returns>The combined replay and residual, or null when no route yields a complete Allow.</returns>
        /// <remarks>The returned batch may be empty when the original declaration already allows distribution
        /// without any OR selections. Existing exact or legacy choices are retained as source-bound entries.</remarks>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceAllowedRoute? GetAllowedRoute(CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            return Availability == Available ? Replay(null, cancellationToken) : null;
        }
        /// <summary>Ranks eligible single-ID routes using the supplied ordering or the effective profile's ranking.</summary>
        /// <remarks>A supplied ranking replaces the profile ranking for this query. An empty ranking disables
        /// suggestions. Read the current decision and actions through <see cref="Evaluation"/>. Repeated occurrences of the best
        /// ID are ordered by source position. A selection input suppresses new single-ID suggestions.</remarks>
        /// <exception cref="System.OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceRecommendationResult GetRecommendation(ComplianceLicensePreferences? preferences = null,
            CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            preferences ??= policy.Rules.GetProfile(context.Profile)?.Preferences ?? ComplianceLicensePreferences.Empty;
            if(!Evaluation.IsComplete)
                return new(ComplianceRecommendationStatus.Incomplete, preferences);
            if(Availability == Unavailable)
                return new(ComplianceRecommendationStatus.Blocked, preferences);
            if(context.OrSelections is not null || context.SelectedBranch is not null)
                return new(ComplianceRecommendationStatus.SelectionSupplied, preferences);
            if(!HasOpenChoices)
                return new(ComplianceRecommendationStatus.NoOpenChoice, preferences);
            if(preferences.LicenseIds.IsEmpty)
                return new(ComplianceRecommendationStatus.Disabled, preferences);
            var candidate = new RankedAlternative();
            AlternativeProjection.FindPreferred(Root!, preferences, cancellationToken, ref candidate);
            if(candidate.Finding is not { } occurrence)
                return new(candidate.HasEligibleLicense ? ComplianceRecommendationStatus.NoMatchingRank :
                    ComplianceRecommendationStatus.NoEligibleLicense, preferences);
            var route = Replay(occurrence.Span, cancellationToken);
            if(route is null)
                return new(ComplianceRecommendationStatus.ReplayRejected, preferences);
            var recommendation = new ComplianceLicenseRecommendation(occurrence.CanonicalLicenseId!, candidate.Rank, occurrence, route);
            return new(ComplianceRecommendationStatus.Recommended, preferences, recommendation);
        }
        ComplianceAllowedRoute? Replay(SpdxSourceSpan? preferred, CancellationToken token) {
            var entries = new List<OrSelection>();
            AlternativeProjection.CollectChoices(Root!, preferred, entries, token);
            var batch = new OrSelectionSet(syntax!.SourceText, entries, token);
            var residual = batch.ApplySelections(syntax, token);
            if(residual is null || !residual.OpenChoices.IsEmpty)
                return null;
            var replayContext = new ComplianceContext {
                Profile = context.Profile,
                Document = context.Document,
                References = context.References,
                Delivery = context.Delivery,
                Ownership = context.Ownership,
                OrSelections = batch
            };
            var replay = ComplianceEngine.EvaluateParsed(syntax, policy, replayContext, token);
            return replay.IsComplete && replay.Finding.Decision == ComplianceDecision.Allow ? new(batch, residual, replay) : null;
        }
    }
}
