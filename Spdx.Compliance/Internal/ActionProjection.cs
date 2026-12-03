using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class ActionProjection(CancellationToken token) {
        static readonly ComplianceActionSummary Empty = new([], []);
        readonly List<ProjectedAction> steps = new();
        readonly Dictionary<(string? Delivery, string Path, string Digest), SharedNoticeAction> notices = new();
        readonly List<OrSelection> path = new();
        internal static ComplianceActionSummary Project(ComplianceEvaluation evaluation, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            if(evaluation.ActionFinding is not { } finding)
                return Empty;
            var projection = new ActionProjection(token);
            projection.Visit(finding);
            token.ThrowIfCancellationRequested();
            return projection.Finish();
        }
        internal static bool IsSuppressed(ComplianceEvaluation evaluation) {
            var finding = evaluation.Finding;
            var projection = evaluation.MatchingProjection;
            return (finding.Projection is not null && projection is not { SuppressActions: false, WasComplete: true }) ||
                !evaluation.IsComplete ||
                finding.Decision is ComplianceDecision.Invalid or ComplianceDecision.Unknown || !finding.ConflictingObservations.IsEmpty ||
                finding.Reason is ComplianceReason.ProhibitedPresence or ComplianceReason.SourceConflict or ComplianceReason.CorrectionMismatch;
        }
        void Visit(ComplianceFinding finding) {
            token.ThrowIfCancellationRequested();
            switch(finding.Kind) {
                case SpdxExpressionKind.Group:
                case SpdxExpressionKind.And:
                    foreach(var child in finding.Children)
                        Visit(child);
                    break;
                case SpdxExpressionKind.Or:
                    VisitOr(finding);
                    break;
                default:
                    // Non-operators can carry explanatory children. Only the finding's own evidence can initiate a step.
                    if(finding is { Reason: ComplianceReason.NoticeUnverified, Notice: not null })
                        Add(new(ComplianceActionKind.VerifyNotice, finding, []));
                    else if(finding is { Reason: ComplianceReason.CorrectionUnconfirmed, PendingCorrectionId: not null })
                        Add(new(ComplianceActionKind.ConfirmCorrection, finding, []));
                    if(finding.NoticeRequirements is { } requirements) {
                        ImmutableArray<OrSelection>? choices = null;
                        foreach(var requirement in requirements) {
                            token.ThrowIfCancellationRequested();
                            if(requirement.Status != ComplianceReason.NoticeUnverified)
                                continue;
                            choices ??= [.. path];
                            AddNotice(finding, requirement, choices.Value);
                        }
                    }
                    break;
            }
        }
        void VisitOr(ComplianceFinding finding) {
            if(finding.SelectedIndex is int selected) {
                Visit(finding.Children[selected]);
                return;
            }
            if(finding.Reason != ComplianceReason.ChoiceRequired || finding.Span is not { } span)
                return;
            var alternatives = ImmutableArray.CreateBuilder<OrActionAlternative>();
            for(int i = 0; i < finding.Children.Length; i++) {
                token.ThrowIfCancellationRequested();
                var child = finding.Children[i];
                if(child.Decision is ComplianceDecision.Allow or ComplianceDecision.Conditional)
                    alternatives.Add(new(i, child));
            }
            Add(new(ComplianceActionKind.RecordChoice, finding, alternatives.ToImmutable()));
            foreach(var alternative in alternatives) {
                path.Add(new(span, alternative.OperandIndex));
                Visit(alternative.Finding);
                path.RemoveAt(path.Count - 1);
            }
        }
        void Add(ComplianceAction action) {
            steps.Add(new([.. path], action, null));
        }
        void AddNotice(ComplianceFinding finding, NoticeRequirementFinding requirement, ImmutableArray<OrSelection> choices) {
            var notice = requirement.Notice;
            var key = (notice.Delivery, notice.File, notice.ExpectedSha256);
            if(!notices.TryGetValue(key, out var shared)) {
                shared = new();
                notices.Add(key, shared);
            }
            bool first = shared.Sources.Count == 0;
            bool firstCurrent = choices.IsEmpty && !shared.HasCurrent;
            shared.Sources.Add(new(finding, requirement, choices));
            if(firstCurrent)
                shared.HasCurrent = true;
            if(first || firstCurrent) {
                var actionFinding = finding with {
                    Notice = notice,
                    Reason = ComplianceReason.NoticeUnverified,
                    Decision = ComplianceDecision.Conditional
                };
                steps.Add(new(choices, new(ComplianceActionKind.VerifyNotice, actionFinding, []), shared));
            }
        }
        ComplianceActionSummary Finish() {
            var current = ImmutableArray.CreateBuilder<ComplianceAction>();
            var contingent = ImmutableArray.CreateBuilder<ComplianceBranchCondition>();
            foreach(var step in steps) {
                token.ThrowIfCancellationRequested();
                var action = step.Action;
                bool active = step.Choices.IsEmpty;
                if(step.Shared is { } shared) {
                    if(!active && shared.HasCurrent)
                        continue;
                    action = action with { NoticeSources = shared.Sources.ToImmutable() };
                }
                if(active)
                    current.Add(action);
                else
                    contingent.Add(new(step.Choices, action));
            }
            return new(current.ToImmutable(), contingent.ToImmutable());
        }
        readonly record struct ProjectedAction(ImmutableArray<OrSelection> Choices, ComplianceAction Action, SharedNoticeAction? Shared);
        sealed class SharedNoticeAction {
            internal ImmutableArray<ComplianceNoticeActionSource>.Builder Sources { get; } =
                ImmutableArray.CreateBuilder<ComplianceNoticeActionSource>();
            internal bool HasCurrent { get; set; }
        }
    }
}
