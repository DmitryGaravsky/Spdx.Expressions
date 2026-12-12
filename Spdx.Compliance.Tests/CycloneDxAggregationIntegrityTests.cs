using System;
using System.Threading;
using NUnit.Framework;
using static Spdx.Compliance.Tests.CycloneDxReportIntegrityTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class CycloneDxAggregationIntegrityTests {
        [Test]
        public void OrdinaryAggregationChecksTheEntireStructureBeforeCallingTheFilter() {
            var report = Analyze(Document).Report;
            var invalid = report.Findings[1];
            var evaluation = invalid.Evaluation;
            var badRows = new[] {
                null!,
                invalid with { Component = null! },
                invalid with { Component = invalid.Component with { Pointer = " " } },
                invalid with { Component = invalid.Component with { Pointer = report.Findings[0].Component.Pointer } },
                invalid with { Component = invalid.Component with { Role = (ComponentRole)42 } },
                invalid with { Evaluation = null! },
                invalid with { Evaluation = evaluation with { Policy = evaluation.Policy with { Id = "foreign" } } },
                invalid with { Evaluation = evaluation with { Finding = null! } },
                invalid with { Evaluation = evaluation with { IsComplete = false } }
            };
            foreach(var badRow in badRows)
                AssertInvalidOrdinary(report with { Findings = report.Findings.SetItem(1, badRow) });
            AssertInvalidOrdinary(report with { Policy = null! });
            AssertInvalidOrdinary(report with { ProductCount = 1, ToolCount = 1 });
            AssertInvalidOrdinary(report with { Findings = default });
            AssertInvalidOrdinary(report with { Issues = default });
            AssertInvalidOrdinary(report with { Issues = [null!], IsComplete = false });
            AssertInvalidOrdinary(report with { Issues = [new(CycloneDxIssueCode.InvalidStructure, "/extra", "Missing component.")] });
            AssertInvalidOrdinary(report with {
                Issues = [new(CycloneDxIssueCode.FindingLimit, "/extra", "Limit exceeded.") {
                Limit = 2,
                ObservedLowerBound = 2
            }],
                IsComplete = false
            });
            AssertInvalidOrdinary(report with { EvidenceLimits = default });
        }
        [Test]
        public void DetailedAggregationChecksTheLastEvidenceRowBeforeCallingTheFilter() {
            var detailed = Analyze(Document);
            var unrelated = Analyze(Document);
            var changed = detailed with { Evidence = detailed.Evidence.SetItem(1, unrelated.Evidence[1]) };
            AssertMalformedDetailed(changed);
            AssertMalformedDetailed(detailed with { Report = detailed.Report with { Findings = [.. detailed.Report.Findings] } });
        }
        [Test]
        public void OrdinaryAggregationAcceptsCallerConstructedReportsAndExplicitIncompleteCoverage() {
            var (policy, findings, issues, _, products, tools) = Analyze(Document).Report;
            var manual = new CycloneDxReport(Policy: policy, Findings: findings, Issues: issues, IsComplete: false,
                ProductCount: products, ToolCount: tools);
            var aggregate = ComplianceAggregator.AggregateCycloneDx(manual, _ => false);
            Assert.That(aggregate.Summary.IsComplete, Is.False);
            Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.EqualTo(2));
            Assert.That(aggregate.Summary.Excluded, Has.Length.EqualTo(2));
        }
        [Test]
        public void AggregatePreservesEvidenceLimitInstancesAndKnownCountAfterFiltering() {
            var report = Analyze(Document, new() { MaxLicenseEvidenceEntries = 1 });
            Assert.That(report.HasMatchingEvidence(), Is.True);
            Assert.That(report.IsComplete, Is.False);
            Assert.That(report.Report.EvidenceLimits, Has.Length.EqualTo(1));
            var limit = report.Report.EvidenceLimits[0];
            Assert.That(report.Evidence[1].Coverage.Limits[0], Is.SameAs(limit));
            var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report, _ => false);
            Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.EqualTo(2));
            Assert.That(aggregate.Summary.IsComplete, Is.False);
            Assert.That(aggregate.Summary.Excluded, Has.Length.EqualTo(2));
            Assert.That(aggregate.EvidenceLimits == report.Report.EvidenceLimits, Is.True);
            Assert.That(aggregate.EvidenceLimits[0], Is.SameAs(limit));
            AssertInvalidOrdinary(report.Report with { EvidenceLimits = [limit, limit] });
            AssertMalformedDetailed(report with { Report = report.Report with { EvidenceLimits = [] } });
        }
        [Test]
        public void CancellationPrecedesReportStructureAndNullPrecedesCancellation() {
            var cancelled = new CancellationToken(canceled: true);
            var valid = Analyze(Document);
            var bad = valid with { Evidence = default };
            var malformed = valid.Report with { Findings = default };
            Assert.Throws<ArgumentNullException>(() => ComplianceAggregator.AggregateDetailedCycloneDx(null!, cancellationToken: cancelled));
            Assert.Throws<ArgumentNullException>(() => ComplianceAggregator.AggregateCycloneDx(null!, cancellationToken: cancelled));
            Assert.Throws<OperationCanceledException>(() => bad.HasMatchingEvidence(cancelled));
            Assert.Throws<OperationCanceledException>(() => ComplianceAggregator.AggregateDetailedCycloneDx(bad, cancellationToken: cancelled));
            Assert.Throws<OperationCanceledException>(() => ComplianceAggregator.AggregateCycloneDx(malformed, cancellationToken: cancelled));
            var filterError = new InvalidOperationException();
            Assert.That(Assert.Throws<InvalidOperationException>(() =>
                ComplianceAggregator.AggregateDetailedCycloneDx(valid, _ => throw filterError)), Is.SameAs(filterError));
        }
        static void AssertInvalidOrdinary(CycloneDxReport report) {
            var error = Assert.Throws<ArgumentException>(() => ComplianceAggregator.AggregateCycloneDx(report, UnexpectedFilter));
            Assert.That(error!.ParamName, Is.EqualTo("report"));
        }
        static void AssertMalformedDetailed(CycloneDxDetailedReport report) {
            var error = Assert.Throws<ArgumentException>(() => ComplianceAggregator.AggregateDetailedCycloneDx(report, UnexpectedFilter));
            Assert.That(error!.ParamName, Is.EqualTo("report"));
        }
        static bool UnexpectedFilter(ComponentOccurrence _) {
            throw new InvalidOperationException("The filter was called before validation finished.");
        }
    }
}
