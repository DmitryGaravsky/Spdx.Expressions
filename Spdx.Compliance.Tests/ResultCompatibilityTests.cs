using System.Linq;
using System.Text.Json;
using NUnit.Framework;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ResultCompatibilityTests {
        [Test]
        public void NewReportMetadataRemainsOutsideTheExistingJsonShape() {
            var policy = Fixtures.Policy().Identity;
            var issue = new CycloneDxIssue(Code: CycloneDxIssueCode.InputLimit, Pointer: "", Message: "Limit exceeded.") {
                Limit = 1,
                ObservedLowerBound = 2
            };
            var (code, pointer, message) = issue;
            Assert.That((code, pointer, message), Is.EqualTo((CycloneDxIssueCode.InputLimit, "", "Limit exceeded.")));
            var report = new CycloneDxReport(Policy: policy, Findings: [], Issues: [issue], IsComplete: false, ProductCount: 0, ToolCount: 0);
            var detailed = new CycloneDxDetailedReport(Report: report, Evidence: []);
            var aggregate = ComplianceAggregator.AggregateCycloneDx(report);
            var diagnostic = new CycloneDxEvidenceLimit("/components/0", "/components/0/licenses/0",
                new(LicenseEvidenceLimitKind.Entries, 1, 2, null));
            var coverage = new CycloneDxEvidenceCoverage(IsComplete: false, FirstSkippedPointer: diagnostic.Pointer) { Limits = [diagnostic] };
            var reportJson = JsonSerializer.SerializeToElement(report with { EvidenceLimits = [diagnostic] });
            var aggregateJson = JsonSerializer.SerializeToElement(aggregate with { EvidenceLimits = [diagnostic] });
            AssertProperties(reportJson, "Policy", "Findings", "Issues", "IsComplete", "ProductCount", "ToolCount");
            AssertProperties(reportJson.GetProperty("Issues")[0], "Code", "Pointer", "Message");
            AssertProperties(aggregateJson, "Policy", "Summary", "Issues");
            AssertProperties(JsonSerializer.SerializeToElement(detailed), "Report", "Evidence", "IsComplete");
            AssertProperties(JsonSerializer.SerializeToElement(coverage), "IsComplete", "FirstSkippedPointer");
        }
        static void AssertProperties(JsonElement element, params string[] expected) {
            Assert.That(element.EnumerateObject().Select(property => property.Name), Is.EquivalentTo(expected));
        }
    }
}
