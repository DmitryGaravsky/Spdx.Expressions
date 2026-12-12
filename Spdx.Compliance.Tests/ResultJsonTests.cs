using System;
using System.Linq;
using System.Text.Json;
using NUnit.Framework;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ResultJsonTests {
        const string Choice = "MIT OR Apache-2.0";
        const string CompleteDocument = """
            {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                {"licenses":[{"expression":"MIT","acknowledgement":"declared"}],"evidence":{"licenses":[{"license":{"id":"MIT"}}]}}
            ]}
            """;
        [TestCase("MIT", Allow, ListedAllow)]
        [TestCase("GPL-3.0-only", Deny, ListedDeny)]
        [TestCase("MIT OR (", Invalid, InvalidSyntax)]
        public void LegacyEvaluationKeepsItsJsonShape(string expression, ComplianceDecision decision, ComplianceReason reason) {
            var result = ComplianceEngine.Evaluate(expression, Fixtures.Policy());
            var json = JsonSerializer.SerializeToElement(result);
            AssertProperties(json, "Policy", "Profile", "SourceText", "Finding", "IsComplete");
            Assert.That(json.GetProperty("Policy").GetProperty("SchemaVersion").GetInt32(), Is.EqualTo(1));
            Assert.That(json.GetProperty("SourceText").GetString(), Is.EqualTo(expression));
            AssertDecision(json.GetProperty("Finding"), decision, reason);
        }
        [Test]
        public void SchemaTwoRetainsAliasNoticeAndActionEvidence() {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"report","termAliases":{"GPL-2.0":"OFL-1.1"},
                 "profiles":{"delivery":{"notices":[{"terms":["OFL-1.1"],"file":"NOTICE","sha256":"{{Fixtures.NoticeDigest}}"}]} }
                }
                """);
            var result = ComplianceEngine.Evaluate("GPL-2.0", policy, new() { Profile = "delivery" });
            var json = JsonSerializer.SerializeToElement(result);
            var finding = json.GetProperty("Finding");
            AssertProperties(json, "Policy", "Profile", "EffectiveProfile", "SourceText", "Finding", "IsComplete");
            Assert.That(json.GetProperty("Policy").GetProperty("SchemaVersion").GetInt32(), Is.EqualTo(2));
            Assert.That(json.GetProperty("EffectiveProfile").GetString(), Is.EqualTo("delivery"));
            Assert.That(finding.GetProperty("TermAlias").GetProperty("EffectiveTerm").GetString(), Is.EqualTo("OFL-1.1"));
            Assert.That(finding.GetProperty("NoticeRequirements")[0].GetProperty("Notice").GetProperty("File").GetString(), Is.EqualTo("NOTICE"));
            var actions = JsonSerializer.SerializeToElement(result.GetActionSummary());
            AssertProperties(actions, "CurrentActions", "BranchConditions");
            var notice = actions.GetProperty("CurrentActions")[0];
            Assert.That(notice.GetProperty("Kind").GetInt32(), Is.EqualTo((int)ComplianceActionKind.VerifyNotice));
            Assert.That(notice.GetProperty("NoticeSources")[0].GetProperty("Finding").GetProperty("Operand").GetString(), Is.EqualTo("GPL-2.0"));
        }
        [Test]
        public void ConclusionAndEvidenceKeepReplayCoordinatesAndAttribution() {
            var policy = Fixtures.Policy();
            var declaration = Source("declared", Choice);
            var conclusion = Source("concluded", "MIT");
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                selection: Selection("declared", Choice, new OrSelection(0, 17, 0)));
            var evaluation = JsonSerializer.SerializeToElement(result);
            var comparison = evaluation.GetProperty("Comparison");
            Assert.That(comparison.GetProperty("Relationship").GetInt32(), Is.EqualTo((int)ConclusionRelationship.ExplicitSelection));
            Assert.That(comparison.GetProperty("Conclusion").GetProperty("Key").GetString(), Is.EqualTo("concluded"));
            var choice = comparison.GetProperty("SuppliedSelection").GetProperty("Selections").GetProperty("Selections")[0];
            Assert.That((choice.GetProperty("Start").GetInt32(), choice.GetProperty("Length").GetInt32(),
                choice.GetProperty("OperandIndex").GetInt32()), Is.EqualTo((0, 17, 0)));
            var finding = evaluation.GetProperty("DeclarationEvaluation").GetProperty("Finding");
            AssertDecision(finding, Allow, ChoiceAllowed);
            Assert.That(finding.GetProperty("SelectedIndex").GetInt32(), Is.Zero);
            Assert.That(finding.GetProperty("Children")[1].GetProperty("Operand").GetString(), Is.EqualTo("Apache-2.0"));
            var evidence = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "MIT"), policy);
            var occurrence = evidence.ToOccurrence("scan:0");
            var aggregate = JsonSerializer.SerializeToElement(ComplianceAggregator.Aggregate([occurrence]));
            Assert.That(aggregate.GetProperty("IsComplete").GetBoolean(), Is.True);
            Assert.That(aggregate.GetProperty("TotalOccurrenceCount").GetInt32(), Is.EqualTo(1));
            var included = aggregate.GetProperty("Included")[0];
            Assert.That(included.GetProperty("Source").GetString(), Is.EqualTo("scan:0"));
            Assert.That(included.GetProperty("EvidenceEvaluation").GetProperty("EffectiveCause").GetProperty("EvidenceKey").GetString(),
                Is.EqualTo("primary"));
            var outcome = aggregate.GetProperty("Policies")[0].GetProperty("Outcomes")[0];
            AssertDecision(outcome, Allow, ListedAllow);
            Assert.That(outcome.GetProperty("Occurrences")[0].GetProperty("Source").GetString(), Is.EqualTo("scan:0"));
        }
        [Test]
        public void IncompleteEvaluationKeepsDiagnosticCoordinatesAndExistingJsonShape() {
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"budget","maxExpressionCharacters":3}""");
            var result = ComplianceEngine.Evaluate(Choice, policy);
            var json = JsonSerializer.SerializeToElement(result);
            Assert.That(json.GetProperty("IsComplete").GetBoolean(), Is.False);
            var finding = json.GetProperty("Finding");
            AssertDecision(finding, Unknown, LimitExceeded);
            var diagnostic = finding.GetProperty("Diagnostics")[0];
            AssertProperties(diagnostic, "Code", "Severity", "Span", "Message");
            Assert.That(diagnostic.GetProperty("Code").GetString(), Is.EqualTo("SPDX_PARSE_LIMIT_EXCEEDED"));
            var span = diagnostic.GetProperty("Span");
            Assert.That((span.GetProperty("Start").GetInt32(), span.GetProperty("Length").GetInt32()), Is.EqualTo((0, 17)));
            var evidence = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "MIT"), policy,
                [LicenseEvidence.FromExpression("observed", "MIT")], limits: new() { MaxLicenseEvidenceEntries = 1 });
            var evidenceJson = JsonSerializer.SerializeToElement(evidence);
            Assert.That(evidenceJson.GetProperty("Coverage").GetProperty("IsEnumerationComplete").GetBoolean(), Is.False);
            var cause = evidenceJson.GetProperty("Causes").EnumerateArray().Single(item => item.GetProperty("Limit").ValueKind == JsonValueKind.Object);
            var limit = cause.GetProperty("Limit");
            Assert.That(limit.GetProperty("Kind").GetInt32(), Is.EqualTo((int)LicenseEvidenceLimitKind.Entries));
            Assert.That((limit.GetProperty("Limit").GetInt32(), limit.GetProperty("ObservedLowerBound").GetInt64()), Is.EqualTo((1, 2L)));
        }
        [TestCase("", null, null)]
        [TestCase(""" "licenses":[{"expression":"MIT"}] """, """[{"expression":"MIT"}]""", null)]
        [TestCase(""" "evidence":{"licenses":[{"license":{"id":"MIT"}}]} """, null, """[{"license":{"id":"MIT"}}]""")]
        [TestCase(""" "licenses":null,"evidence":{"licenses":[]} """, "null", "[]")]
        [TestCase(""" "licenses":0,"evidence":{"licenses":false} """, "0", "false")]
        public void CycloneDxOmitsOnlyAbsentRawFields(string properties, string? declaration, string? observations) {
            string document = $$"""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{ {{properties}} }]}""";
            var policy = Fixtures.Policy();
            using(var stream = Fixtures.Json(document)) {
                var report = CycloneDxComplianceAnalyzer.Analyze(stream, policy);
                var json = JsonSerializer.SerializeToElement(report).GetProperty("Findings")[0];
                AssertRaw(json, "Declaration", declaration);
                AssertRaw(json, "ObservedLicenses", observations);
            }
            using(var stream = Fixtures.Json(document)) {
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy);
                var json = JsonSerializer.SerializeToElement(detailed);
                var sources = json.GetProperty("Evidence")[0].GetProperty("Sources");
                var declarationSource = sources.EnumerateArray().Single(source => source.GetProperty("Role").GetInt32() ==
                    (int)CycloneDxLicenseRole.Primary);
                AssertRaw(declarationSource, "RawValue", declaration == """[{"expression":"MIT"}]""" ? "\"MIT\"" : declaration);
                AssertRaw(declarationSource, "RawEntry", declaration == """[{"expression":"MIT"}]""" ? """{"expression":"MIT"}""" : declaration);
            }
        }
        [TestCase(CompleteDocument, true)]
        [TestCase("""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{"expression":"MIT"}]},null]}""", false)]
        public void CycloneDxAggregatesKeepCoverageAndRawEvidence(string document, bool complete) {
            using(var stream = Fixtures.Json(document)) {
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, Fixtures.Policy());
                var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(detailed);
                var json = JsonSerializer.SerializeToElement(aggregate);
                var summary = json.GetProperty("Summary");
                Assert.That(summary.GetProperty("IsComplete").GetBoolean(), Is.EqualTo(complete));
                Assert.That(json.GetProperty("Issues").GetArrayLength(), Is.EqualTo(complete ? 0 : 1));
                var occurrence = summary.GetProperty("Included")[0];
                Assert.That(occurrence.GetProperty("Source").GetString(), Is.EqualTo("/components/0"));
                var source = occurrence.GetProperty("Evidence").GetProperty("Sources")[0];
                AssertRaw(source, "RawValue", "\"MIT\"");
                AssertRaw(source, "RawEntry", complete ? """{"expression":"MIT","acknowledgement":"declared"}""" : """{"expression":"MIT"}""");
            }
        }
        [Test]
        public void CompositeResultsRejectReadingTheirOwnJsonAndEmptyObjects() {
            var policy = Fixtures.Policy();
            var evaluation = ComplianceEngine.Evaluate(Choice, policy);
            var occurrence = new ComplianceEvaluationOccurrence("report:0", evaluation);
            AssertWriteOnly(evaluation.Finding);
            AssertWriteOnly(evaluation);
            AssertWriteOnly(occurrence);
            AssertWriteOnly(evaluation.GetActionSummary());
            AssertWriteOnly(ComplianceAggregator.Aggregate([occurrence]));
            AssertWriteOnly(ComplianceAggregator.Aggregate([]));
            using(var stream = Fixtures.Json(CompleteDocument)) {
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy);
                AssertWriteOnly(detailed.Report);
                AssertWriteOnly(detailed);
                AssertWriteOnly(ComplianceAggregator.AggregateDetailedCycloneDx(detailed));
            }
            using(var stream = Fixtures.Json("""{"bomFormat":"CycloneDX","specVersion":"1.6"}""")) {
                var empty = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy);
                AssertWriteOnly(empty.Report);
                AssertWriteOnly(empty);
                AssertWriteOnly(ComplianceAggregator.AggregateDetailedCycloneDx(empty));
            }
        }
        [Test]
        public void PartialObjectWithoutDecisionCannotBecomeAnAllowFinding() {
            AssertRejected<ComplianceFinding>("""{"Reason":1}""");
            AssertRejected<ComplianceEvaluation>("""{"Profile":"default","Finding":{"Reason":1},"IsComplete":true}""");
            AssertRejected<ComplianceEvaluation>("""{"Profile":"default","IsComplete":true}""");
        }
        [Test]
        public void InvalidJsonAndIncompatibleValuesStillFollowSerializerRules() {
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<ComplianceFinding>("{"));
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<ComplianceFinding>("[]"));
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<ComplianceFinding>("""{"Decision":[]}"""));
            Assert.That(JsonSerializer.Deserialize<ComplianceFinding>("null"), Is.Null);
        }
        [Test]
        public void SimpleValuesStillRoundTripAndExistingUnsupportedTypesStillRejectReading() {
            var policy = Fixtures.Policy();
            var identity = policy.Identity;
            Assert.That(JsonSerializer.Deserialize<CompliancePolicyIdentity>(JsonSerializer.Serialize(identity)), Is.EqualTo(identity));
            var choice = new OrSelection(0, 17, 0);
            Assert.That(JsonSerializer.Deserialize<OrSelection>(JsonSerializer.Serialize(choice)), Is.EqualTo(choice));
            Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<LicenseEvidence>("{}"));
            Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<LicenseEvidenceEvaluation>("{}"));
            Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<ConclusionEvaluation>("{}"));
            Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<ConclusionComparison>("{}"));
            Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<ComplianceAlternativeAnalysis>("{}"));
            var batch = new OrSelectionSet(Choice, [choice]);
            string batchJson = JsonSerializer.Serialize(batch);
            string requestJson = JsonSerializer.Serialize(new ConclusionSelection("declaration", batch));
            Assert.Throws<InvalidOperationException>(() => JsonSerializer.Deserialize<OrSelectionSet>(batchJson));
            Assert.Throws<InvalidOperationException>(() => JsonSerializer.Deserialize<ConclusionSelection>(requestJson));
        }
        [Test]
        public void CompositeRecordsPreserveTheirPositionalConstructorsAndCopySemantics() {
            var policy = Fixtures.Policy().Identity;
            var finding = new ComplianceFinding(Decision: Allow, Reason: ListedAllow);
            var evaluation = new ComplianceEvaluation(Policy: policy, Profile: "default", SourceText: "MIT", Finding: finding, IsComplete: true);
            var occurrence = new ComplianceEvaluationOccurrence(Source: "scan", Evaluation: evaluation);
            var actions = new ComplianceActionSummary(CurrentActions: [], BranchConditions: []);
            var summary = new ComplianceAggregate(Included: [occurrence], Excluded: [], Policies: [], IsComplete: true, TotalOccurrenceCount: 1);
            var report = new CycloneDxReport(Policy: policy, Findings: [], Issues: [], IsComplete: true, ProductCount: 0, ToolCount: 0);
            var detailed = new CycloneDxDetailedReport(Report: report, Evidence: []);
            var aggregate = new CycloneDxAggregate(Policy: policy, Summary: summary, Issues: []);
            var (decision, reason) = finding;
            var (effectivePolicy, profile, sourceText, effectiveFinding, complete) = evaluation;
            var (source, original) = occurrence;
            var (current, branches) = actions;
            var (included, excluded, groups, summaryComplete, count) = summary;
            var (reportPolicy, findings, issues, reportComplete, products, tools) = report;
            var (originalReport, evidence) = detailed;
            var (aggregatePolicy, originalSummary, aggregateIssues) = aggregate;
            Assert.That(new ComplianceFinding(decision, reason), Is.EqualTo(finding with { }));
            Assert.That(new ComplianceEvaluation(effectivePolicy, profile, sourceText, effectiveFinding, complete), Is.EqualTo(evaluation with { }));
            Assert.That(new ComplianceEvaluationOccurrence(source, original), Is.EqualTo(occurrence with { }));
            Assert.That(new ComplianceActionSummary(current, branches), Is.EqualTo(actions with { }));
            Assert.That(new ComplianceAggregate(included, excluded, groups, summaryComplete, count), Is.EqualTo(summary with { }));
            Assert.That(new CycloneDxReport(reportPolicy, findings, issues, reportComplete, products, tools), Is.EqualTo(report with { }));
            Assert.That(new CycloneDxDetailedReport(originalReport, evidence), Is.EqualTo(detailed with { }));
            Assert.That(new CycloneDxAggregate(aggregatePolicy, originalSummary, aggregateIssues), Is.EqualTo(aggregate with { }));
            Assert.That(occurrence with { Source = "other" }, Is.Not.EqualTo(occurrence));
        }
        static void AssertWriteOnly<T>(T result) {
            AssertRejected<T>(JsonSerializer.Serialize(result));
            AssertRejected<T>("{}");
        }
        static void AssertRejected<T>(string json) {
            var error = Assert.Throws<NotSupportedException>(() => JsonSerializer.Deserialize<T>(json));
            Assert.That(error!.Message, Does.Contain("Evaluate the original inputs again."));
        }
        static void AssertProperties(JsonElement element, params string[] expected) {
            Assert.That(element.EnumerateObject().Select(property => property.Name), Is.EquivalentTo(expected));
        }
        static void AssertRaw(JsonElement element, string property, string? expected) {
            bool present = element.TryGetProperty(property, out var value);
            Assert.That(present, Is.EqualTo(expected is not null), property);
            if(present)
                Assert.That(value.GetRawText(), Is.EqualTo(expected), property);
        }
        static void AssertDecision(JsonElement finding, ComplianceDecision decision, ComplianceReason reason) {
            Assert.That((finding.GetProperty("Decision").GetInt32(), finding.GetProperty("Reason").GetInt32()),
                Is.EqualTo(((int)decision, (int)reason)));
        }
    }
}
