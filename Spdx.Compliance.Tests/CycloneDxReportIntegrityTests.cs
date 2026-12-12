using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Runtime.CompilerServices;
using NUnit.Framework;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class CycloneDxReportIntegrityTests {
        internal const string Document = """
            {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                {"licenses":[{"expression":"OFL-1.1"}]},
                {"licenses":[{"expression":"GPL-3.0-only"}]}]}
            """;
        const string Empty = """{"bomFormat":"CycloneDX","specVersion":"1.6"}""";
        [Test]
        public void CompatibleCopiesAndIndependentReportParts() {
            var original = Analyze(Document);
            var (report, evidence) = original;
            var rebuilt = new CycloneDxDetailedReport(Report: report with { Policy = report.Policy with { } },
                Evidence: [.. evidence.Select(row => row with {
                    ActionSourcePointer = row.ActionSourcePointer is { } pointer ? new string(pointer.AsSpan()) : null
                })]);
            Assert.That(original.IsComplete, Is.True);
            Assert.That(original.HasMatchingEvidence(), Is.True);
            Assert.That(rebuilt.IsComplete, Is.True);
            Assert.That(rebuilt.HasMatchingEvidence(), Is.True);
            Assert.That(ComplianceAggregator.AggregateDetailedCycloneDx(rebuilt).Summary.TotalOccurrenceCount, Is.EqualTo(2));
            Assert.That(report with { }, Is.EqualTo(report));
            var independentlyAnalyzed = Analyze(Document);
            Assert.That(independentlyAnalyzed.Report, Is.Not.EqualTo(report));
            AssertUnmatched(original with { Evidence = independentlyAnalyzed.Evidence });
            AssertUnmatched(original with { Report = independentlyAnalyzed.Report });
            AssertUnmatched(original with { Evidence = [evidence[1], evidence[0]] });
            AssertUnmatched(original with { Evidence = [evidence[0], evidence[0]] });
            AssertUnmatched(original with { Evidence = [evidence[0], null!] });
            AssertUnmatched(original with { Evidence = [evidence[0]] });
            AssertUnmatched(original with { Evidence = default });
            AssertUnmatched(original with { Report = null! });
            AssertUnmatched(new(new(report.Policy, report.Findings, report.Issues, report.IsComplete, report.ProductCount, report.ToolCount),
                evidence));
        }
        [Test]
        public void EachReportFieldDetachesTheDetailedAnalysis() {
            AssertInitProperties<CycloneDxReport>(nameof(CycloneDxReport.Policy), nameof(CycloneDxReport.Findings),
                nameof(CycloneDxReport.Issues), nameof(CycloneDxReport.IsComplete), nameof(CycloneDxReport.ProductCount),
                nameof(CycloneDxReport.ToolCount));
            var detailed = Analyze(Document);
            var report = detailed.Report;
            var changed = new[] {
                report with { Policy = report.Policy with { Id = "foreign" } },
                report with { Findings = [.. report.Findings] },
                report with { Issues = [new(CycloneDxIssueCode.InvalidStructure, "/extra", "Missing component.")] },
                report with { IsComplete = false },
                report with { ProductCount = 1 },
                report with { ToolCount = 1 },
                report with { EvidenceLimits = default }
            };
            foreach(var replacement in changed)
                AssertUnmatched(detailed with { Report = replacement });
            var shortened = report with { Findings = [report.Findings[0]], ProductCount = 1 };
            AssertUnmatched(new(shortened, [detailed.Evidence[0]]));
            var restored = shortened with { Findings = report.Findings, ProductCount = report.ProductCount };
            AssertUnmatched(detailed with { Report = restored });
            Assert.That(detailed.HasMatchingEvidence(), Is.True);
        }
        [Test]
        public void EachEvidenceFieldDetachesTheDetailedAnalysis() {
            AssertInitProperties<CycloneDxComponentEvidence>(nameof(CycloneDxComponentEvidence.Component),
                nameof(CycloneDxComponentEvidence.ConclusionMode), nameof(CycloneDxComponentEvidence.CheckAllEvidencePresence),
                nameof(CycloneDxComponentEvidence.Sources), nameof(CycloneDxComponentEvidence.Conclusion),
                nameof(CycloneDxComponentEvidence.RequestedSelection), nameof(CycloneDxComponentEvidence.EffectiveCause),
                nameof(CycloneDxComponentEvidence.Causes), nameof(CycloneDxComponentEvidence.ActionSourcePointer),
                nameof(CycloneDxComponentEvidence.Coverage));
            var detailed = Analyze(Document);
            var row = detailed.Evidence[0];
            var conclusion = ComplianceEngine.EvaluateConclusion(Source("declaration", "MIT"), Source("conclusion", "MIT"), Fixtures.Policy());
            var changed = new[] {
                row with { Component = row.Component with { } },
                row with { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection },
                row with { CheckAllEvidencePresence = !row.CheckAllEvidencePresence },
                row with { Sources = [.. row.Sources] },
                row with { Conclusion = conclusion },
                row with { RequestedSelection = new("/components/0/licenses/0/expression", new("OFL-1.1", [])) },
                row with { EffectiveCause = row.EffectiveCause with { } },
                row with { Causes = [.. row.Causes] },
                row with { ActionSourcePointer = "/changed" },
                row with { Coverage = row.Coverage with { } },
                row with { Coverage = null! }
            };
            foreach(var replacement in changed)
                AssertUnmatched(detailed with { Evidence = detailed.Evidence.SetItem(0, replacement) });
            var restored = changed[0] with { Component = row.Component };
            AssertUnmatched(detailed with { Evidence = detailed.Evidence.SetItem(0, restored) });
            Assert.That(detailed.HasMatchingEvidence(), Is.True);
        }
        [TestCase(Empty, true)]
        [TestCase("{", false)]
        [TestCase("""{"bomFormat":"CycloneDX","specVersion":"1.5"}""", false)]
        [TestCase("""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[false]}""", false)]
        public void EmptyAndFailedAnalysesStillHaveMatchingEvidence(string json, bool complete) {
            var report = Analyze(json);
            Assert.That(report.HasMatchingEvidence(), Is.True);
            Assert.That(report.IsComplete, Is.EqualTo(complete));
            Assert.That(ComplianceAggregator.AggregateDetailedCycloneDx(report).Summary.IsComplete, Is.EqualTo(complete));
            if(complete)
                Assert.That(report, Is.EqualTo(Analyze(json)));
            Assert.That(new CycloneDxDetailedReport(report.Report with { }, ImmutableArray<CycloneDxComponentEvidence>.Empty)
                .HasMatchingEvidence(), Is.True);
        }
        internal static CycloneDxDetailedReport Analyze(string document, ComplianceLimits? limits = null) {
            using(var stream = Fixtures.Json(document)) {
                return CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, Fixtures.Policy(),
                    options: new() { ConclusionMode = CycloneDxConclusionMode.Audit }, limits: limits);
            }
        }
        static void AssertUnmatched(CycloneDxDetailedReport report) {
            Assert.That(report.HasMatchingEvidence(), Is.False);
            Assert.That(report.IsComplete, Is.False);
        }
        static void AssertInitProperties<T>(params IEnumerable<string> expected) {
            var init = typeof(T).GetProperties().Where(property => property.SetMethod is { IsPublic: true } setter &&
                setter.ReturnParameter.GetRequiredCustomModifiers().Contains(typeof(IsExternalInit)));
            Assert.That(init.Select(property => property.Name), Is.EquivalentTo(expected));
        }
    }
}
