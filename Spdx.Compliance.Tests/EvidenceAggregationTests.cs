using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using NUnit.Framework;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class EvidenceAggregationTests {
        const string PolicyJson = """
            {"id":"summary","schemaVersion":2,"allow":["MIT","Apache-2.0"],
             "notices":[{"terms":["Apache-2.0"],"file":"NOTICE",
                "sha256":"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"}]}
            """;
        [Test]
        public void MixedOccurrencesUseFinalActionsAndRetainEachEvidenceSource() {
            var policy = Fixtures.Policy(PolicyJson);
            const string text = "MIT OR Apache-2.0";
            var primary = LicenseEvidence.FromExpression("primary", text) with { ExpressionStart = 50 };
            var conclusion = LicenseEvidence.FromIdentifier("partner", "Apache-2.0");
            var observation = LicenseEvidence.FromIdentifier("observed", "Apache-2.0") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable
            };
            var options = new LicenseEvidenceOptions { Conclusion = conclusion, TrustMode = ConclusionTrustMode.AcceptUniqueSelection };
            var accepted = ComplianceEngine.EvaluateEvidence(primary, policy, [observation], options);
            var incomplete = ComplianceEngine.EvaluateEvidence(primary, policy, [observation], new() {
                Conclusion = conclusion,
                TrustMode = ConclusionTrustMode.AcceptUniqueSelection,
                IsInputAnalysisComplete = false
            });
            var standalone = ComplianceEngine.EvaluateConclusion(Source("declaration", "MIT"), Source("conclusion", "MIT"), policy);
            var ordinary = ComplianceEngine.Evaluate("MIT", policy);
            var summary = ComplianceAggregator.Aggregate([
                new("plain", ordinary), accepted.ToOccurrence("accepted"), standalone.ToOccurrence("pair"),
                incomplete.ToOccurrence("incomplete")
            ], include: item => item.Source != "incomplete");
            Assert.That(summary.TotalOccurrenceCount, Is.EqualTo(4));
            Assert.That(summary.IsComplete, Is.False);
            Assert.That(summary.Included.Select(item => item.Source), Is.EqualTo(new[] { "plain", "accepted", "pair" }));
            Assert.That(summary.Excluded.Single().EvidenceEvaluation, Is.SameAs(incomplete));
            Assert.That(summary.Included[2].Conclusion, Is.SameAs(standalone));
            var group = summary.Policies.Single();
            Assert.That(group.Outcomes.Sum(bucket => bucket.Occurrences.Length), Is.EqualTo(3));
            var action = group.Actions.Single().Current.Single();
            Assert.That(action.Occurrence, Is.SameAs(summary.Included[1]));
            Assert.That(action.Occurrence.Evaluation, Is.SameAs(accepted.EffectiveEvaluation));
            Assert.That(action.Occurrence.EvidenceEvaluation, Is.SameAs(accepted));
            Assert.That(action.Occurrence.Conclusion, Is.SameAs(accepted.Conclusion));
            Assert.That(action.Occurrence.Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(action.Occurrence.EvidenceEvaluation!.Primary!.Evidence, Is.SameAs(primary));
            Assert.That(action.Occurrence.EvidenceEvaluation.ConclusionSource!.Evidence, Is.SameAs(conclusion));
            Assert.That(action.Occurrence.EvidenceEvaluation.AdditionalEvidence.Single().Evidence, Is.SameAs(observation));
            Assert.That(action.Occurrence.Evaluation.ActionSourceKey, Is.EqualTo("primary"));
            Assert.That(action.Occurrence.Evaluation.ActionSourceText, Is.EqualTo(text));
            Assert.That((action.Action.Kind, action.Action.Span?.Start, action.Action.Span?.Length),
                Is.EqualTo((ComplianceActionKind.VerifyNotice, 7, 10)));
            Assert.That(incomplete.BaseEvaluation!.GetActionSummary().CurrentActions, Has.Length.EqualTo(1));
            var includedIncomplete = ComplianceAggregator.Aggregate([incomplete.ToOccurrence("incomplete")]);
            Assert.That(includedIncomplete.Policies.Single().Outcomes.Single().IsComplete, Is.False);
            Assert.That(includedIncomplete.Policies.Single().Actions, Is.Empty);
        }
        [Test]
        public void CopiesOnlyExposeEvidenceForMatchingOccurrenceInputs() {
            var policy = Fixtures.Policy(PolicyJson);
            var primary = LicenseEvidence.FromIdentifier("primary", "MIT");
            var result = ComplianceEngine.EvaluateEvidence(primary, policy,
                options: new() { Conclusion = LicenseEvidence.FromIdentifier("partner", "MIT") });
            Assert.Throws<ArgumentNullException>(() => result.ToOccurrence(null!));
            Assert.Throws<ArgumentException>(() => result.ToOccurrence(" \t"));
            var occurrence = result.ToOccurrence("sample");
            var clone = occurrence with { Evaluation = occurrence.Evaluation with { } };
            Assert.That(clone.EvidenceEvaluation, Is.SameAs(result));
            Assert.That(clone.Conclusion, Is.SameAs(result.Conclusion));
            foreach(var changed in new[] {
                occurrence with { Source = "Sample" },
                occurrence with { Evaluation = occurrence.Evaluation with { SourceText = " Apache-2.0 " } },
                occurrence with { Evaluation = occurrence.Evaluation with { Finding = occurrence.Evaluation.Finding with { } } }
            }) {
                Assert.That(changed.EvidenceEvaluation, Is.Null);
                Assert.That(changed.Conclusion, Is.Null);
                var legacy = new ComplianceEvaluationOccurrence(changed.Source, changed.Evaluation);
                Assert.That(JsonSerializer.Serialize(changed), Is.EqualTo(JsonSerializer.Serialize(legacy)));
            }
            var standalone = Source("declaration", "MIT");
            var legacyPair = ComplianceEngine.EvaluateConclusion(standalone, Source("conclusion", "MIT"), policy).ToOccurrence("pair");
            Assert.That(JsonSerializer.SerializeToElement(legacyPair).TryGetProperty("EvidenceEvaluation", out _), Is.False);
            Assert.That(JsonSerializer.SerializeToElement(legacyPair).TryGetProperty("Conclusion", out _), Is.True);
            Assert.That(JsonSerializer.SerializeToElement(occurrence).TryGetProperty("EvidenceEvaluation", out _), Is.True);
        }
        [Test]
        public void TruncatedEvidenceDoesNotMakeTheAggregateOccurrenceCountUnknown() {
            var policy = Fixtures.Policy("""{"id":"deny","schemaVersion":2,"deny":["GPL-3.0-only"]}""");
            var primary = LicenseEvidence.FromIdentifier("primary", "GPL-3.0-only");
            var complete = ComplianceEngine.EvaluateEvidence(primary, policy);
            var truncated = ComplianceEngine.EvaluateEvidence(primary, policy, EnumerateObservation(),
                limits: new() { MaxLicenseEvidenceEntries = 1 });
            var summary = ComplianceAggregator.Aggregate([complete.ToOccurrence("complete"), truncated.ToOccurrence("truncated")]);
            Assert.That(summary.TotalOccurrenceCount, Is.EqualTo(2));
            Assert.That(summary.IsComplete, Is.False);
            var outcomes = summary.Policies.Single().Outcomes;
            Assert.That(outcomes.Select(bucket => (bucket.Decision, bucket.Reason, bucket.IsComplete)),
                Is.EqualTo(new[] { (ComplianceDecision.Deny, ComplianceReason.ListedDeny, true),
                    (ComplianceDecision.Deny, ComplianceReason.ListedDeny, false) }));
            var evidence = outcomes[1].Occurrences.Single().EvidenceEvaluation!;
            Assert.That(evidence.Coverage.TotalCount, Is.Null);
            Assert.That(evidence.Coverage.FirstSkippedIndex, Is.EqualTo(1));
            var limit = evidence.Causes.Single(cause => cause.Limit is not null);
            Assert.That(limit.Finding.Reason, Is.EqualTo(ComplianceReason.LimitExceeded));
            Assert.That(limit.Limit!.Kind, Is.EqualTo(LicenseEvidenceLimitKind.Entries));
        }
        [Test]
        public void MixedDetailedReportUsesContingentActionsButOmitsConflictedPairAdvice() {
            var policy = Fixtures.Policy(PolicyJson);
            const string text = "MIT OR Apache-2.0";
            var primary = LicenseEvidence.FromExpression("primary", text);
            var open = ComplianceEngine.EvaluateEvidence(primary, policy);
            var conflicting = LicenseEvidence.FromIdentifier("other", "MIT") with { Applicability = LicenseEvidenceApplicability.Applicable };
            var conflict = ComplianceEngine.EvaluateEvidence(primary, policy, [conflicting], new() {
                Conclusion = LicenseEvidence.FromIdentifier("partner", "Apache-2.0"),
                TrustMode = ConclusionTrustMode.AcceptUniqueSelection
            });
            const string document = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{"license":{"id":"Apache-2.0"}}]}]}
                """;
            using(var stream = Fixtures.Json(document)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy);
                var component = ComplianceAggregator.AggregateDetailedCycloneDx(report).Summary.Included.Single();
                var summary = ComplianceAggregator.Aggregate([component, open.ToOccurrence("open"), conflict.ToOccurrence("conflict")]);
                Assert.That(summary.TotalOccurrenceCount, Is.EqualTo(3));
                Assert.That(summary.IsComplete, Is.True);
                var bucket = summary.Policies.Single().Actions.Single(item => item.Kind == ComplianceActionKind.VerifyNotice);
                var current = bucket.Current.Single();
                Assert.That(current.Occurrence, Is.SameAs(component));
                Assert.That(current.Occurrence.Evidence!.ActionSourcePointer, Is.EqualTo("/components/0/licenses/0/license/id"));
                var contingent = bucket.Contingent.Single();
                Assert.That(contingent.Occurrence.EvidenceEvaluation, Is.SameAs(open));
                Assert.That(contingent.Occurrence.Evaluation.ActionSourceKey, Is.EqualTo("primary"));
                Assert.That((contingent.Action.Span?.Start, contingent.Action.Span?.Length), Is.EqualTo((7, 10)));
                Assert.That(contingent.RequiredChoices, Is.EqualTo(new[] { new OrSelection(0, 17, 1) }));
                var blocked = summary.Included[2];
                Assert.That(blocked.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.SourceConflict));
                Assert.That(blocked.Evaluation.ActionSourceKey, Is.Null);
                Assert.That(blocked.Conclusion!.GetActionSummary().CurrentActions, Has.Length.EqualTo(1));
                Assert.That(summary.Policies.Single().Actions.SelectMany(item => item.Current.Concat(item.Contingent))
                    .Any(action => action.Occurrence == blocked), Is.False);
            }
        }
        static IEnumerable<LicenseEvidence> EnumerateObservation() {
            yield return LicenseEvidence.FromIdentifier("observed", "MIT") with { Applicability = LicenseEvidenceApplicability.Applicable };
        }
    }
}
