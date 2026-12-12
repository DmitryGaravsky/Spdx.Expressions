using System;
using System.Collections.Generic;
using System.Linq;
using NUnit.Framework;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class OccurrenceIdentityTests {
        [TestCase("plain")]
        [TestCase("cyclonedx")]
        [TestCase("detailed")]
        [TestCase("conclusion")]
        [TestCase("evidence")]
        public void CopiesKeepCompatibleEvidenceAndDetachIrreversibly(string kind) {
            var original = CreateOccurrence(kind);
            var (key, evaluation) = original;
            var plain = new ComplianceEvaluationOccurrence(key, evaluation);
            var reconstructed = new ComplianceEvaluation(Policy: evaluation.Policy with { }, Profile: evaluation.Profile,
                SourceText: evaluation.SourceText, Finding: evaluation.Finding, IsComplete: evaluation.IsComplete);
            var same = original with { Source = new string(key.AsSpan()), Evaluation = reconstructed };
            AssertEquivalent(original, same);
            AssertEquivalent(same, original with { });
            AssertEquivalent(original, original with { });
            Assert.That(same.Component, Is.SameAs(original.Component));
            Assert.That(same.Evidence, Is.SameAs(original.Evidence));
            Assert.That(same.Conclusion, Is.SameAs(original.Conclusion));
            Assert.That(same.EvidenceEvaluation, Is.SameAs(original.EvidenceEvaluation));
            var moved = original with { Source = key.ToUpperInvariant() };
            var restoredKey = moved with { Source = key };
            AssertDetached(restoredKey);
            AssertEquivalent(plain, restoredKey);
            foreach(var replacement in new[] {
                evaluation with { Policy = evaluation.Policy with { Id = "different" } },
                evaluation with { Profile = "different" },
                evaluation with { SourceText = "different" },
                evaluation with { IsComplete = !evaluation.IsComplete },
                evaluation with { Finding = evaluation.Finding with { } },
                null!
            }) {
                var changed = original with { Evaluation = replacement };
                AssertDetached(changed);
                var restoredEvaluation = changed with { Evaluation = evaluation };
                AssertDetached(restoredEvaluation);
                AssertEquivalent(plain, restoredEvaluation);
                AssertEquivalent(restoredKey, restoredEvaluation);
            }
            if(kind == "plain")
                AssertEquivalent(original, plain);
            else {
                Assert.That(original.Equals(plain), Is.False);
                Assert.That(original != plain, Is.True);
                Assert.That(new[] { original, restoredKey }.Distinct().Count(), Is.EqualTo(2));
            }
        }
        [Test]
        public void LinkedFindingIdentityDistinguishesValueEqualFindings() {
            var original = CreateOccurrence("cyclonedx");
            var copied = original.Evaluation with { Finding = original.Evaluation.Finding with { } };
            Assert.That(copied, Is.EqualTo(original.Evaluation));
            var other = new ComplianceEvaluationOccurrence(original.Source, copied, original.Component);
            Assert.That(original.Equals(other), Is.False);
            Assert.That(original != other, Is.True);
            Assert.That(new HashSet<ComplianceEvaluationOccurrence> { original, other }, Has.Count.EqualTo(2));
        }
        [Test]
        public void RepeatedProjectionFromOneEvidenceEvaluationIsEqual() {
            var first = CreateOccurrence("evidence");
            var second = first.EvidenceEvaluation!.ToOccurrence(first.Source);
            AssertEquivalent(first, second);
        }
        static ComplianceEvaluationOccurrence CreateOccurrence(string kind) {
            var policy = Fixtures.Policy();
            if(kind == "plain")
                return new("sample", ComplianceEngine.Evaluate("MIT", policy));
            if(kind == "evidence") {
                var result = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromIdentifier("primary", "MIT"), policy,
                    options: new() { Conclusion = LicenseEvidence.FromIdentifier("conclusion", "MIT") });
                return result.ToOccurrence("sample");
            }
            if(kind == "conclusion") {
                var result = ComplianceEngine.EvaluateConclusion(Source("primary", "MIT"), Source("conclusion", "MIT"), policy);
                return result.ToOccurrence("sample");
            }
            using(var document = Fixtures.Json(CycloneDxReportIntegrityTests.Document)) {
                var aggregate = kind == "detailed"
                    ? ComplianceAggregator.AggregateDetailedCycloneDx(CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy))
                    : ComplianceAggregator.AggregateCycloneDx(CycloneDxComplianceAnalyzer.Analyze(document, policy));
                return aggregate.Summary.Included[0];
            }
        }
        static void AssertEquivalent(ComplianceEvaluationOccurrence first, ComplianceEvaluationOccurrence second) {
            Assert.That(first.Equals(first), Is.True);
            Assert.That(first.Equals(second), Is.True);
            Assert.That(second.Equals(first), Is.True);
            Assert.That(first == second, Is.True);
            Assert.That(first != second, Is.False);
            Assert.That(first.GetHashCode(), Is.EqualTo(second.GetHashCode()));
            Assert.That(new HashSet<ComplianceEvaluationOccurrence> { first }.Contains(second), Is.True);
            Assert.That(new Dictionary<ComplianceEvaluationOccurrence, int> { [first] = 1 }[second], Is.EqualTo(1));
            Assert.That(new[] { first, second }.Distinct().Count(), Is.EqualTo(1));
        }
        static void AssertDetached(ComplianceEvaluationOccurrence occurrence) {
            Assert.That(occurrence.Component, Is.Null);
            Assert.That(occurrence.Evidence, Is.Null);
            Assert.That(occurrence.Conclusion, Is.Null);
            Assert.That(occurrence.EvidenceEvaluation, Is.Null);
        }
    }
}
