using System;
using System.Collections.Generic;
using System.Threading;

namespace Spdx.Compliance {
    sealed class CycloneDxAnalysisIdentity {
        // Empty detailed analyses have no evidence rows that can be interchanged.
        internal static CycloneDxAnalysisIdentity Empty { get; } = new();
    }
    readonly record struct CycloneDxEvidenceBinding(CycloneDxAnalysisIdentity Analysis, int Index);
    static class CycloneDxReportIntegrity {
        const string InvalidReport = "The CycloneDX report has inconsistent structure, policy or coverage.";
        const string InvalidDetailedReport = "The CycloneDX findings and detailed evidence must match their original analysis.";
        internal static void ValidateReport(CycloneDxReport report, CancellationToken token) {
            if(!CheckReport(report, token, out _))
                throw new ArgumentException(InvalidReport, nameof(report));
        }
        internal static void ValidateDetailedReport(CycloneDxDetailedReport report, CancellationToken token) {
            if(!CheckDetailed(report, token, out _))
                throw new ArgumentException(InvalidDetailedReport, nameof(report));
        }
        internal static bool CheckDetailed(CycloneDxDetailedReport detailed, CancellationToken token, out bool complete) {
            token.ThrowIfCancellationRequested();
            complete = false;
            var report = detailed.Report;
            var evidence = detailed.Evidence;
            if(report?.Analysis is not { } analysis || report.Findings.IsDefault ||
                evidence.IsDefault || evidence.Length != report.Findings.Length || !CheckReport(report, token, out var limits))
                return false;
            var covered = limits is null ? null : new HashSet<CycloneDxEvidenceLimit>();
            bool coverageComplete = true;
            for(int index = 0; index < evidence.Length; index++) {
                token.ThrowIfCancellationRequested();
                var detail = evidence[index];
                var finding = report.Findings[index];
                if(detail?.Binding is not { } binding || !ReferenceEquals(binding.Analysis, analysis) || binding.Index != index ||
                    !ReferenceEquals(detail.Component, finding.Component) ||
                    !ReferenceEquals(detail.EffectiveCause?.Finding, finding.Evaluation.Finding) ||
                    detail.ActionSourcePointer != finding.Evaluation.ActionSourceKey || detail.Sources.IsDefault || detail.Causes.IsDefault ||
                    detail.Coverage is not { } coverage || coverage.Limits.IsDefault || coverage.IsComplete && !coverage.Limits.IsEmpty)
                    return false;
                foreach(var limit in coverage.Limits) {
                    token.ThrowIfCancellationRequested();
                    if(limits?.Contains(limit) != true)
                        return false;
                    covered!.Add(limit);
                }
                coverageComplete &= coverage.IsComplete;
            }
            token.ThrowIfCancellationRequested();
            if(covered?.Count != limits?.Count)
                return false;
            complete = report.IsComplete && coverageComplete;
            return true;
        }
        static bool CheckReport(CycloneDxReport report, CancellationToken token, out HashSet<CycloneDxEvidenceLimit>? limits) {
            token.ThrowIfCancellationRequested();
            limits = null;
            if(report.Policy is null || report.Findings.IsDefault || report.Issues.IsDefault || report.EvidenceLimits.IsDefault ||
                report.IsComplete && (!report.Issues.IsEmpty || !report.EvidenceLimits.IsEmpty))
                return false;
            var pointers = new HashSet<string>(StringComparer.Ordinal);
            int tools = 0;
            foreach(var finding in report.Findings) {
                token.ThrowIfCancellationRequested();
                if(finding?.Component is not { } component || finding.Evaluation is not { Finding: not null, Profile: not null } evaluation ||
                    evaluation.Policy != report.Policy || report.IsComplete && !evaluation.IsComplete ||
                    string.IsNullOrWhiteSpace(component.Pointer) || !pointers.Add(component.Pointer))
                    return false;
                switch(component.Role) {
                    case ComponentRole.Tool:
                        tools++;
                        break;
                    case ComponentRole.Root or ComponentRole.Component or ComponentRole.Nested:
                        break;
                    default:
                        return false;
                }
            }
            if(report.ToolCount != tools || report.ProductCount != report.Findings.Length - tools)
                return false;
            foreach(var issue in report.Issues) {
                token.ThrowIfCancellationRequested();
                if(!IsValidIssue(issue))
                    return false;
            }
            if(!report.EvidenceLimits.IsEmpty) {
                limits = new();
                foreach(var limit in report.EvidenceLimits) {
                    token.ThrowIfCancellationRequested();
                    if(!IsValidLimit(limit, pointers) || !limits.Add(limit))
                        return false;
                }
            }
            token.ThrowIfCancellationRequested();
            return true;
        }
        static bool IsValidIssue(CycloneDxIssue? issue) {
            if(issue?.Pointer is null || issue.Message is null || !Enum.IsDefined(issue.Code))
                return false;
            if(issue.Limit is null && issue.ObservedLowerBound is null)
                return true;
            return issue.Code is CycloneDxIssueCode.InputLimit or CycloneDxIssueCode.DepthLimit or CycloneDxIssueCode.FindingLimit &&
                issue.Limit is > 0 && issue.ObservedLowerBound > issue.Limit;
        }
        static bool IsValidLimit(CycloneDxEvidenceLimit? diagnostic, HashSet<string> pointers) {
            if(diagnostic?.Limit is not { } limit || string.IsNullOrWhiteSpace(diagnostic.ComponentPointer) ||
                !pointers.Contains(diagnostic.ComponentPointer) || string.IsNullOrWhiteSpace(diagnostic.Pointer) ||
                !Enum.IsDefined(limit.Kind) || limit.Limit <= 0 || limit.ObservedLowerBound <= limit.Limit)
                return false;
            if(diagnostic.Pointer == diagnostic.ComponentPointer)
                return true;
            return diagnostic.Pointer.AsSpan().StartsWith(diagnostic.ComponentPointer, StringComparison.Ordinal) &&
                diagnostic.Pointer.Length > diagnostic.ComponentPointer.Length && diagnostic.Pointer[diagnostic.ComponentPointer.Length] == '/';
        }
    }
}
