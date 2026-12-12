using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Threading;

namespace Spdx.Compliance {
    /// <summary>Summarizes evaluated occurrences without re-evaluating the license inputs.</summary>
    public static class ComplianceAggregator {
        /// <summary>Aggregates a sequence of available evaluations. Supply unique source keys across the sequence.
        /// The optional filter selects which available occurrences contribute to the groups.
        /// Set <paramref name="sourceIsComplete"/> to false when enumeration upstream skipped unknown occurrences.</summary>
        public static ComplianceAggregate Aggregate(IEnumerable<ComplianceEvaluationOccurrence> occurrences,
            Func<ComplianceEvaluationOccurrence, bool>? include = null, bool sourceIsComplete = true,
            CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(occurrences);
            return AggregateCore(occurrences, include, sourceIsComplete, sourceIsComplete, cancellationToken);
        }
        /// <summary>Aggregates a CycloneDX report with optional filtering by structural role, JSON Pointer or other occurrence fields.
        /// Document issues and incomplete work apply even to a filtered subset.</summary>
        /// <exception cref="ArgumentException">The report structure, policy or coverage is inconsistent.</exception>
        public static CycloneDxAggregate AggregateCycloneDx(CycloneDxReport report,
            Func<ComponentOccurrence, bool>? include = null, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(report);
            CycloneDxReportIntegrity.ValidateReport(report, cancellationToken);
            return AggregateCycloneDxCore(report, null, include, cancellationToken);
        }
        /// <summary>Aggregates a detailed CycloneDX report, retaining its original per-occurrence evidence and action coordinates.</summary>
        /// <exception cref="ArgumentException">The report or its evidence does not match the original detailed analysis.</exception>
        public static CycloneDxAggregate AggregateDetailedCycloneDx(CycloneDxDetailedReport report,
            Func<ComponentOccurrence, bool>? include = null, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(report);
            CycloneDxReportIntegrity.ValidateDetailedReport(report, cancellationToken);
            return AggregateCycloneDxCore(report.Report, report.Evidence, include, cancellationToken);
        }
        static CycloneDxAggregate AggregateCycloneDxCore(CycloneDxReport report, ImmutableArray<CycloneDxComponentEvidence>? evidence,
            Func<ComponentOccurrence, bool>? include, CancellationToken token) {
            var summary = AggregateCore(ReadOccurrences(report, evidence), include is null ? null : item => include(item.Component!),
                report.Issues.IsEmpty, report.IsComplete, token);
            return new(report.Policy, summary, report.Issues) { EvidenceLimits = report.EvidenceLimits };
        }
        static IEnumerable<ComplianceEvaluationOccurrence> ReadOccurrences(CycloneDxReport report,
            ImmutableArray<CycloneDxComponentEvidence>? evidence) {
            for(int index = 0; index < report.Findings.Length; index++) {
                var finding = report.Findings[index];
                var detail = evidence?[index];
                var evaluation = finding.Evaluation;
                // Legacy schema 1 reports retain their original per-field advice. Aggregation sees the occurrence's correction too.
                if(finding.Correction is { Failed: true } && !evaluation.AreActionsSuppressed)
                    evaluation = evaluation.WithProjection(evaluation.Finding, evaluation.EffectiveProfile, evaluation.SourceKey,
                        suppressActions: true);
                yield return new(finding.Component.Pointer, evaluation, finding.Component, detail);
            }
        }
        static ComplianceAggregate AggregateCore(IEnumerable<ComplianceEvaluationOccurrence> occurrences,
            Func<ComplianceEvaluationOccurrence, bool>? include, bool totalKnown, bool complete, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            var sources = new HashSet<string>(StringComparer.Ordinal);
            var included = ImmutableArray.CreateBuilder<ComplianceEvaluationOccurrence>();
            var excluded = ImmutableArray.CreateBuilder<ComplianceEvaluationOccurrence>();
            foreach(var occurrence in occurrences) {
                token.ThrowIfCancellationRequested();
                ArgumentNullException.ThrowIfNull(occurrence);
                ArgumentNullException.ThrowIfNull(occurrence.Evaluation);
                if(string.IsNullOrWhiteSpace(occurrence.Source) || !sources.Add(occurrence.Source))
                    throw new ArgumentException("Each evaluation needs a unique nonempty source key.", nameof(occurrences));
                complete &= IsComplete(occurrence);
                var destination = include?.Invoke(occurrence) == false ? excluded : included;
                destination.Add(occurrence);
            }
            var policies = ImmutableArray.CreateBuilder<CompliancePolicyAggregate>();
            foreach(var group in included.GroupBy(item => PolicyKey(item, token))) {
                var outcomes = group.GroupBy(item => OutcomeKey(item, token))
                    .Select(bucket => new ComplianceOutcomeBucket(bucket.Key.Decision, bucket.Key.Reason, bucket.Key.IsComplete,
                        bucket.Key.Role, [.. bucket]));
                var actions = ReadActions(group, token).GroupBy(item => (item.Action.Kind, item.Action.Reason))
                    .Select(bucket => new ComplianceActionBucket(bucket.Key.Kind, bucket.Key.Reason,
                        [.. bucket.Where(item => item.RequiredChoices.IsEmpty)], [.. bucket.Where(item => !item.RequiredChoices.IsEmpty)]));
                policies.Add(new(group.Key.Policy, group.Key.Profile, group.Key.EffectiveProfile, [.. outcomes], [.. actions]));
            }
            token.ThrowIfCancellationRequested();
            int? total = totalKnown ? sources.Count : null;
            return new(included.ToImmutable(), excluded.ToImmutable(), policies.ToImmutable(), complete, total);
        }
        static (CompliancePolicyIdentity Policy, string Profile, string? EffectiveProfile) PolicyKey(ComplianceEvaluationOccurrence item,
            CancellationToken token) {
            token.ThrowIfCancellationRequested();
            var evaluation = item.Evaluation;
            return (evaluation.Policy, evaluation.Profile, evaluation.EffectiveProfile);
        }
        static (ComplianceDecision Decision, ComplianceReason Reason, bool IsComplete, ComponentRole? Role) OutcomeKey(
            ComplianceEvaluationOccurrence item, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            var evaluation = item.Evaluation;
            return (evaluation.Finding.Decision, evaluation.Finding.Reason, IsComplete(item), item.Component?.Role);
        }
        static bool IsComplete(ComplianceEvaluationOccurrence item) {
            return item.Evaluation.IsComplete && item.Evidence?.Coverage.IsComplete != false && item.EvidenceEvaluation?.IsComplete != false;
        }
        static IEnumerable<ComplianceActionOccurrence> ReadActions(IEnumerable<ComplianceEvaluationOccurrence> group, CancellationToken token) {
            foreach(var occurrence in group) {
                var actions = occurrence.Evaluation.GetActionSummary(token);
                foreach(var action in actions.CurrentActions) {
                    token.ThrowIfCancellationRequested();
                    yield return new(occurrence, action, []);
                }
                foreach(var condition in actions.BranchConditions) {
                    token.ThrowIfCancellationRequested();
                    yield return new(occurrence, condition.Action, condition.RequiredChoices);
                }
            }
        }
    }
}
