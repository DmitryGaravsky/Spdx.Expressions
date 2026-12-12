using System;
using System.Linq;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class CycloneDxBudgetTests {
        const string Primary = "/components/0/licenses/0/expression";
        const string Observer = "/components/0/evidence/licenses/0/expression";
        const string Simple = """{"licenses":[{"expression":"MIT"}]}""";
        [Test]
        public void ValidatesEveryDocumentBudgetBeforeReading([Values(-1, 0)] int value) {
            var policy = Fixtures.Policy();
            (ComplianceLimits Limits, string Parameter)[] invalid = [
                (new() { MaxLicenseEvidenceEntries = value }, nameof(ComplianceLimits.MaxLicenseEvidenceEntries)),
                (new() { MaxLicenseEvidenceCharacters = value }, nameof(ComplianceLimits.MaxLicenseEvidenceCharacters)),
                (new() { MaxLicenseEvidenceWork = value }, nameof(ComplianceLimits.MaxLicenseEvidenceWork)),
                (new() { MaxLicenseEvidenceProjectedCharacters = value }, nameof(ComplianceLimits.MaxLicenseEvidenceProjectedCharacters))
            ];
            using(var document = Fixtures.Json(Document(Simple))) {
                foreach(var (limits, parameter) in invalid) {
                    var ordinary = Assert.Throws<ArgumentOutOfRangeException>(() =>
                        CycloneDxComplianceAnalyzer.Analyze(document, policy, limits: limits));
                    var detailed = Assert.Throws<ArgumentOutOfRangeException>(() =>
                        CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, limits: limits));
                    Assert.That(ordinary!.ParamName, Is.EqualTo(parameter));
                    Assert.That(detailed!.ParamName, Is.EqualTo(parameter));
                    Assert.That(document.Position, Is.Zero);
                }
            }
            Assert.DoesNotThrow(() => Fixtures.Policy(limits: new() {
                MaxLicenseEvidenceWork = value,
                MaxLicenseEvidenceProjectedCharacters = value
            }));
        }
        [TestCase("legacy")]
        [TestCase("combined")]
        [TestCase("detailed")]
        public void EntryExhaustionKeepsRootNestedAndToolOccurrences(string mode) {
            const string input = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{
                  "component":{"licenses":[{"expression":"MIT"}]},
                  "tools":{"components":[{"licenses":[{"expression":"MIT"}]}]}},
                  "components":[{"licenses":[{"expression":"MIT"}],
                    "components":[{"licenses":[{"expression":"MIT"}]}]}]}
                """;
            var report = Analyze(input, mode, new() { MaxLicenseEvidenceEntries = 1 }, out var detailed);
            Assert.That(report.IsComplete, Is.False);
            Assert.That(report.Issues, Is.Empty);
            Assert.That(report.Findings.Select(finding => finding.Component.Role),
                Is.EqualTo(new[] { ComponentRole.Root, ComponentRole.Component, ComponentRole.Nested, ComponentRole.Tool }));
            Assert.That(report.Findings.Select(finding => finding.Evaluation.Finding.Reason),
                Is.EqualTo(new[] { ListedAllow, LimitExceeded, LimitExceeded, LimitExceeded }));
            Assert.That(report.Findings.Skip(1).Select(finding => finding.Declaration[0].GetProperty("expression").GetString()),
                Is.All.EqualTo("MIT"));
            var first = report.EvidenceLimits.Single();
            Assert.That((first.ComponentPointer, first.Pointer), Is.EqualTo(("/components/0", "/components/0/licenses/0")));
            Assert.That((first.Limit.Kind, first.Limit.Limit, first.Limit.ObservedLowerBound, first.Limit.Span),
                Is.EqualTo((LicenseEvidenceLimitKind.Entries, 1, 2L, (SpdxSourceSpan?)null)));
            var aggregate = detailed is null ? ComplianceAggregator.AggregateCycloneDx(report) :
                ComplianceAggregator.AggregateDetailedCycloneDx(detailed);
            Assert.That(aggregate.EvidenceLimits.Single(), Is.SameAs(first));
            Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.EqualTo(4));
            if(detailed is not null) {
                Assert.That(detailed.HasMatchingEvidence(), Is.True);
                Assert.That(detailed.Evidence[2].Coverage.FirstSkippedPointer, Is.EqualTo("/components/0/components/0/licenses/0"));
                foreach(var detail in detailed.Evidence.Skip(1))
                    Assert.That(detail.Coverage.Limits.Single(), Is.SameAs(first));
            }
        }
        [TestCase("legacy")]
        [TestCase("combined")]
        [TestCase("detailed")]
        public void UnfittingInputKeepsTextBudgetForLaterComponents(string mode) {
            const string longTerm = """{"licenses":[{"expression":"Apache-2.0"}]}""";
            var report = Analyze(Document(Simple, longTerm, Simple), mode, new() { MaxLicenseEvidenceCharacters = 6 }, out _);
            Assert.That(report.Findings.Select(row => row.Evaluation.Finding.Reason),
                Is.EqualTo(new[] { ListedAllow, LimitExceeded, ListedAllow }));
            var exceeded = report.EvidenceLimits.Single();
            Assert.That(exceeded.ComponentPointer, Is.EqualTo("/components/1"));
            Assert.That(exceeded.Pointer, Is.EqualTo("/components/1/licenses/0/expression"));
            Assert.That((exceeded.Limit.Kind, exceeded.Limit.Limit, exceeded.Limit.ObservedLowerBound),
                Is.EqualTo((LicenseEvidenceLimitKind.InputCharacters, 6, 13L)));
        }
        [Test]
        public void ReportsMultipleKindsAndOnlyTheFirstCharacterFailureInAnOccurrence() {
            const string component = """
                {"licenses":[{"expression":"MIT"}],"evidence":{"licenses":[
                    {"expression":"Apache-2.0"},{"expression":"GPL-3.0-only"},{"expression":"MIT"}]}}
                """;
            var limits = new ComplianceLimits { MaxLicenseEvidenceCharacters = 3, MaxLicenseEvidenceEntries = 3 };
            var report = Analyze(Document(component), "detailed", limits, out var detailed);
            Assert.That(report.EvidenceLimits.Select(limit => limit.Limit.Kind),
                Is.EqualTo(new[] { LicenseEvidenceLimitKind.InputCharacters, LicenseEvidenceLimitKind.Entries }));
            Assert.That(report.EvidenceLimits.Select(limit => limit.Pointer),
                Is.EqualTo(new[] { Observer, "/components/0/evidence/licenses/2" }));
            Assert.That(detailed!.Evidence.Single().Coverage.Limits, Is.EqualTo(report.EvidenceLimits));
            Assert.That(detailed.Evidence.Single().Coverage.FirstSkippedPointer, Is.EqualTo(Observer));
        }
        [TestCase("legacy")]
        [TestCase("combined")]
        [TestCase("detailed")]
        public void WorkStopPreservesEstablishedDenialAndSkipsFollowingComponents(string mode) {
            const string denied = """
                {"licenses":[{"expression":"GPL-3.0-only"}],"evidence":{"licenses":[{"expression":"MIT"},{"expression":"MIT"}]}}
                """;
            var report = Analyze(Document(denied, Simple), mode, new() { MaxLicenseEvidenceWork = 10 }, out _);
            Assert.That(report.Findings.Select(finding => finding.Evaluation.Finding.Reason), Is.EqualTo(new[] { ListedDeny, LimitExceeded }));
            Assert.That(report.Findings.Select(finding => finding.Evaluation.IsComplete), Is.All.False);
            Assert.That(report.Findings.Select(finding => finding.Evaluation.GetActionSummary().CurrentActions.Length), Is.All.Zero);
            var exceeded = report.EvidenceLimits.Single();
            Assert.That(exceeded.ComponentPointer, Is.EqualTo("/components/0"));
            Assert.That(exceeded.Limit.Kind, Is.EqualTo(LicenseEvidenceLimitKind.EvaluationWork));
            Assert.That(exceeded.Limit.ObservedLowerBound, Is.GreaterThan(10));
        }
        [TestCase("legacy")]
        [TestCase("combined")]
        [TestCase("detailed")]
        public void NestedOperandProjectionsUseAnInclusiveDocumentBudget(string mode) {
            const string wrapped = """{"licenses":[{"expression":"((MIT))"}]}""";
            var tooSmall = Analyze(Document(wrapped, Simple), mode, new() { MaxLicenseEvidenceProjectedCharacters = 14 }, out _);
            Assert.That(tooSmall.Findings.Select(finding => finding.Evaluation.Finding.Reason), Is.All.EqualTo(LimitExceeded));
            var exceeded = tooSmall.EvidenceLimits.Single();
            Assert.That(exceeded.Pointer, Is.EqualTo(Primary));
            Assert.That((exceeded.Limit.Kind, exceeded.Limit.Limit, exceeded.Limit.ObservedLowerBound),
                Is.EqualTo((LicenseEvidenceLimitKind.ProjectedCharacters, 14, 15L)));
            Assert.That((exceeded.Limit.Span?.Start, exceeded.Limit.Span?.Length), Is.EqualTo((0, 7)));
            var enough = Analyze(Document(wrapped), mode, new() { MaxLicenseEvidenceProjectedCharacters = 15 }, out _);
            Assert.That(enough.IsComplete, Is.True);
            Assert.That(enough.EvidenceLimits, Is.Empty);
        }
        [Test]
        public void ProjectionStopContinuesPresenceWithoutAnOperandOnlyInTheCurrentOccurrence() {
            const string present = """{"licenses":[{"expression":"((MIT OR GPL-3.0-only))"}]}""";
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"presence","globalProhibitions":["GPL-3.0-only"]}""");
            using(var stream = Fixtures.Json(Document(present, present))) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, limits: new() { MaxLicenseEvidenceProjectedCharacters = 1 });
                Assert.That(report.HasMatchingEvidence(), Is.True);
                var first = report.Evidence[0].EffectiveCause;
                Assert.That((first.Pointer, first.ProhibitedTerm), Is.EqualTo((Primary, "GPL-3.0-only")));
                Assert.That((first.Finding.Decision, first.Finding.Reason), Is.EqualTo((Deny, ProhibitedPresence)));
                Assert.That((first.Finding.Span?.Start, first.Finding.Span?.Length), Is.EqualTo((9, 12)));
                Assert.That(first.Finding.Operand, Is.Null);
                Assert.That(report.Evidence[1].EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
                Assert.That(report.Evidence[1].Coverage.Limits.Single(), Is.SameAs(report.Report.EvidenceLimits.Single()));
            }
        }
        [Test]
        public void OrdinaryCausePrecedesObservationConflictWithAvailableBudgets() {
            const string conflicting = """
                {"licenses":[{"license":{"name":"Unrecognized wording"}}],"evidence":{"licenses":[{"license":{"id":"MIT"}}]}}
                """;
            Analyze(Document(conflicting), "detailed", new(), out var detailed);
            var reasons = detailed!.Evidence.Single().Causes.Select(item => item.Finding.Reason);
            Assert.That(reasons, Is.EqualTo(new[] { NamedTerms, SourceConflict }));
        }
        [TestCase("AND", Deny, AndDenied)]
        [TestCase("OR", Unknown, LimitExceeded)]
        public void PartialTreeRetainsOnlyMandatoryDenials(string operation, ComplianceDecision decision, ComplianceReason reason) {
            string component = $$$"""{"licenses":[{"expression":"(GPL-3.0-only {{{operation}}} MIT)"}]}""";
            var report = Analyze(Document(component), "detailed", new() { MaxLicenseEvidenceProjectedCharacters = 1 }, out _);
            var evaluation = report.Findings.Single().Evaluation;
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo((decision, reason)));
            Assert.That(evaluation.IsComplete, Is.False);
            Assert.That(evaluation.AreActionsSuppressed, Is.True);
        }
        [Test]
        public void ReplayInterruptionLeavesUnverifiedRoutesUnavailable(
            [Values(LicenseEvidenceLimitKind.EvaluationWork, LicenseEvidenceLimitKind.ProjectedCharacters)] LicenseEvidenceLimitKind kind,
            [Values(0, 1)] int operand) {
            const string declarativeText = "MIT OR GPL-3.0-only";
            const string pair = """
                {"licenses":[{"expression":"MIT","acknowledgement":"concluded"}],
                 "evidence":{"licenses":[{"expression":"MIT OR GPL-3.0-only","acknowledgement":"declared"}]}}
                """;
            var selection = new ConclusionSelection(Observer, new(declarativeText, [new(0, declarativeText.Length, operand)]));
            var settings = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection };
            var policy = Fixtures.Policy();
            bool testedInterruptionAfterAdmission = false;
            bool reachedCompletion = false;
            for(int ceiling = 1; ceiling <= 200; ceiling++) {
                var limits = kind == LicenseEvidenceLimitKind.EvaluationWork
                    ? new ComplianceLimits { MaxLicenseEvidenceWork = ceiling }
                    : new() { MaxLicenseEvidenceProjectedCharacters = ceiling };
                using(var stream = Fixtures.Json(Document(pair))) {
                    var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, settings, limits: limits,
                        optionsForComponent: _ => new() { Selection = selection });
                    var row = report.Evidence.Single();
                    var evaluation = report.Report.Findings.Single().Evaluation;
                    if(report.IsComplete) {
                        Assert.That(evaluation.Finding.Reason, Is.EqualTo(operand == 0 ? ChoiceAllowed : SourceConflict));
                        reachedCompletion = true;
                        break;
                    }
                    testedInterruptionAfterAdmission |= row.RequestedSelection is not null;
                    Assert.That(report.HasMatchingEvidence(), Is.True);
                    Assert.That(evaluation.Finding.Reason, Is.EqualTo(LimitExceeded), $"limit {ceiling}");
                    Assert.That(row.Causes.Select(cause => cause.Finding.Reason), Does.Not.Contain(SelectionMismatch), $"limit {ceiling}");
                    Assert.That(evaluation.AreActionsSuppressed, Is.True);
                }
            }
            Assert.That(testedInterruptionAfterAdmission, Is.True);
            Assert.That(reachedCompletion, Is.True);
        }
        [Test]
        public void EmptyTextRemainsAdmissibleAfterTheLastCharacterIsConsumed() {
            const string fields = """
                {"licenses":[{"expression":"MIT"}],"evidence":{"licenses":[{"expression":"Apache-2.0"},{"expression":""}]}}
                """;
            var report = Analyze(Document(fields), "detailed", new() { MaxLicenseEvidenceCharacters = 3 }, out var detailed);
            Assert.That(report.EvidenceLimits.Single().Limit.ObservedLowerBound, Is.EqualTo(4));
            Assert.That(detailed!.Evidence.Single().Sources.Select(source => source.Evaluation.Finding.Reason),
                Is.EqualTo(new[] { ListedAllow, FieldEmpty }));
        }
        static CycloneDxReport Analyze(string input, string mode, ComplianceLimits limits, out CycloneDxDetailedReport? detailed) {
            const string combined = """
                {"schemaVersion":2,"id":"budgets-combined","allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"],"verifyConclusions":true}
                """;
            var policy = mode == "combined" ? Fixtures.Policy(combined) : Fixtures.Policy();
            using(var stream = Fixtures.Json(input)) {
                detailed = mode == "detailed" ? CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, limits: limits) : null;
                return detailed?.Report ?? CycloneDxComplianceAnalyzer.Analyze(stream, policy, limits: limits);
            }
        }
        static string Document(params string[] components) {
            string values = string.Join(",", components);
            return $$"""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{{values}}]}""";
        }
    }
}
