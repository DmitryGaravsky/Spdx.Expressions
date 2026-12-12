using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ParsedEvaluationTests {
        const string DefaultPolicy = """{"schemaVersion":1,"id":"default-limits","allow":["MIT"]}""";
        static readonly SpdxParseOptions LargerBudgets = new() {
            MaxInputLength = 100_000,
            MaxIdentifierLength = 1_000,
            MaxTokens = 30_000,
            MaxNodes = 15_000,
            MaxParenthesisDepth = 256
        };
        [TestCase(" \r\n((mit))\t", ListedAllow)]
        [TestCase("GPL-2.0-only\tWITH\r\nClasspath-exception-2.0", PairAllowed)]
        [TestCase("MIT+", OrLaterUnlisted)]
        [TestCase("Example-Unknown", UnknownId)]
        [TestCase("DocumentRef-Doc:LicenseRef-local", ReferenceUnresolved)]
        public void MatchesTextEvaluationForAdmittedSource(string source, ComplianceReason reason) {
            var policy = Fixtures.Policy();
            var syntax = Parse(source);
            var fromText = ComplianceEngine.Evaluate(source, policy);
            var fromSyntax = ComplianceEngine.EvaluateParsed(syntax, policy);
            Assert.That(fromSyntax.SourceText, Is.SameAs(source));
            Assert.That(fromSyntax.Finding.Reason, Is.EqualTo(reason));
            Assert.That(fromSyntax.Finding.Span, Is.EqualTo(syntax.Root.Span));
            Assert.That(JsonSerializer.Serialize(fromSyntax), Is.EqualTo(JsonSerializer.Serialize(fromText)));
        }
        [TestCase(1)]
        [TestCase(2)]
        public void ExposesTheEmbeddedRegistryWithoutExtendingLegacyJson(int schema) {
            var policy = Fixtures.Policy($$"""{"schemaVersion":{{schema}},"id":"registry","allow":["MIT"]}""");
            var evaluation = ComplianceEngine.Evaluate("mit", policy);
            Assert.That(evaluation.RegistryIdentity, Is.SameAs(SpdxLicenseRegistry.Default.Identity));
            Assert.That(evaluation.RegistryIdentity.LicenseListVersion, Is.EqualTo("3.29.0"));
            Assert.That(JsonSerializer.SerializeToElement(evaluation).TryGetProperty("RegistryIdentity", out _), Is.False);
            Assert.That(JsonSerializer.SerializeToElement(evaluation.RegistryIdentity).GetProperty("LicensesSha256").GetString(),
                Is.EqualTo(SpdxLicenseRegistry.Default.Identity.LicensesSha256));
        }
        [Test]
        public void ReusesSelectionsAndReferenceEvidenceUnderTheRequestedProfile() {
            const string text = "DocumentRef-Doc:LicenseRef-Example OR GPL-3.0-only";
            var syntax = Parse(text);
            var approval = new ComplianceReferenceDefinition("A", "Example", "approved\n"u8);
            var references = new ComplianceReferenceEvidence(["A", "B"], [approval], [new("B", "Doc", "A")]);
            var context = new ComplianceContext { Document = "B", References = references, OrSelections = new(text, [new(0, 50, 0)]) };
            var policy = Fixtures.Policy();
            var allowed = ComplianceEngine.EvaluateParsed(syntax, policy, context);
            Assert.That(allowed.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            Assert.That(allowed.Finding.Children[0].Reference!.TargetDocument, Is.EqualTo("A"));
            var denied = ComplianceEngine.EvaluateParsed(syntax, policy, new() {
                Document = "B",
                References = references,
                OrSelections = context.OrSelections,
                Profile = "ban"
            });
            Assert.That(denied.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(denied.Finding.Children[0].Reason, Is.EqualTo(ChoiceAllowed));
            var unconfigured = ComplianceEngine.EvaluateParsed(syntax, policy, new() { Profile = "missing" });
            Assert.That(unconfigured.Finding.Reason, Is.EqualTo(ProfileUnconfigured));
        }
        [Test]
        public void AdmitsDepth64AndRejectsDepth65BeforeEvaluation() {
            var policy = Fixtures.Policy(DefaultPolicy);
            string atLimit = NestedMit(64);
            var admitted = ComplianceEngine.EvaluateParsed(Parse(atLimit), policy);
            Assert.That(admitted.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(admitted.IsComplete, Is.True);
            AssertLimit(NestedMit(65), policy, SpdxParseLimitKind.ParenthesisDepth, 64, 65);
        }
        [Test]
        public void UsesOriginalLengthIncludingPaddingAndEnforcesPolicyLimit() {
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"short","allow":["MIT"],"maxExpressionCharacters":5}""");
            string atLimit = "\tMIT\r";
            Assert.That(ComplianceEngine.EvaluateParsed(Parse(atLimit), policy).Finding.Decision, Is.EqualTo(Allow));
            var limit = AssertLimit("\tMIT\r\n", policy, SpdxParseLimitKind.InputLength, 5, 6);
            Assert.That((limit.Span.Start, limit.Span.Length), Is.EqualTo((0, 6)));
        }
        [Test]
        public void EnforcesNativeLengthIdentifierTokenAndNodeCeilings() {
            var policy = Fixtures.Policy(DefaultPolicy);
            AssertLimit(new string(' ', 65_534) + "MIT", policy, SpdxParseLimitKind.InputLength, 65_536, 65_537);
            AssertLimit("LicenseRef-" + new string('a', 257), policy, SpdxParseLimitKind.IdentifierLength, 256, 257);
            AssertLimit(string.Join(" OR ", Enumerable.Repeat("M+", 5_500)), policy, SpdxParseLimitKind.Tokens, 16_384, 16_499);
            AssertLimit(string.Join(" OR ", Enumerable.Repeat("M", 8_192)), policy, SpdxParseLimitKind.Nodes, 8_192, 8_193);
        }
        [Test]
        public void MatchingSelectionRemainsUnavailableWhenAdmissionExceedsLimit() {
            const string text = "MIT OR Apache-2.0";
            var context = new ComplianceContext { OrSelections = new(text, []) };
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"short","maxExpressionCharacters":3}""");
            var result = ComplianceEngine.EvaluateParsed(Parse(text), policy, context);
            Assert.That(result.Finding.Decision, Is.EqualTo(Unknown));
            Assert.That(result.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(result.Finding.Diagnostics.Single().Limit!.Kind, Is.EqualTo(SpdxParseLimitKind.InputLength));
            Assert.That(result.IsComplete, Is.False);
            Assert.That(result.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(JsonSerializer.Serialize(result), Is.EqualTo(JsonSerializer.Serialize(ComplianceEngine.Evaluate(text, policy, context))));
        }
        [Test]
        public void StaleSelectionPreservesRejectionAndLimitEvidence() {
            const string text = "MIT OR Apache-2.0";
            var context = new ComplianceContext { OrSelections = new("MIT OR Apache-2.1", []) };
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"short","maxExpressionCharacters":3}""");
            var result = ComplianceEngine.EvaluateParsed(Parse(text), policy, context);
            Assert.That(result.Finding.Decision, Is.EqualTo(Invalid));
            Assert.That(result.Finding.Reason, Is.EqualTo(SelectionMismatch));
            var failure = result.Finding.Children.Single();
            Assert.That(failure.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(failure.Diagnostics.Single().Limit!.Kind, Is.EqualTo(SpdxParseLimitKind.InputLength));
            Assert.That(result.IsComplete, Is.False);
            Assert.That(result.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(JsonSerializer.Serialize(result), Is.EqualTo(JsonSerializer.Serialize(ComplianceEngine.Evaluate(text, policy, context))));
        }
        [Test]
        public void KeepsLegacyJsonDiagnosticShapeAndContinuesToNextComponent() {
            string source = JsonSerializer.Serialize(new {
                bomFormat = "CycloneDX",
                specVersion = "1.6",
                components = new[] {
                    new { licenses = new[] { new { expression = new string(' ', 201) } }, evidence = new { licenses = Array.Empty<object>() } },
                    new { licenses = new[] { new { expression = "MIT" } }, evidence = new { licenses = Array.Empty<object>() } }
                }
            });
            using(var document = Fixtures.Json(source)) {
                var report = CycloneDxComplianceAnalyzer.Analyze(document, Fixtures.Policy());
                Assert.That(report.IsComplete, Is.False);
                var failure = report.Findings[0].Evaluation;
                Assert.That(failure.Finding.Reason, Is.EqualTo(LimitExceeded));
                Assert.That(failure.Finding.Diagnostics.Single().Limit!.Kind, Is.EqualTo(SpdxParseLimitKind.InputLength));
                Assert.That(failure.GetActionSummary().CurrentActions, Is.Empty);
                Assert.That(report.Findings[1].Evaluation.Finding.Reason, Is.EqualTo(ListedAllow));
                using(var json = JsonDocument.Parse(JsonSerializer.Serialize(report))) {
                    var evaluation = json.RootElement.GetProperty("Findings")[0].GetProperty("Evaluation");
                    Assert.That(evaluation.GetProperty("Policy").GetProperty("SchemaVersion").GetInt32(), Is.EqualTo(1));
                    var finding = evaluation.GetProperty("Finding");
                    Assert.That(finding.GetProperty("Decision").GetInt32(), Is.EqualTo(4));
                    Assert.That(finding.GetProperty("Reason").GetInt32(), Is.EqualTo(9));
                    Assert.That(finding.GetProperty("Diagnostics").GetRawText(), Is.EqualTo(
                        """[{"Code":"SPDX_PARSE_LIMIT_EXCEEDED","Severity":1,"Span":{"Start":0,"Length":201},"Message":"An inclusive parser budget was exceeded."}]"""));
                }
            }
        }
        [Test]
        public void KeepsNullTextUnambiguousAndObservesCancellation() {
            var policy = Fixtures.Policy();
            Assert.That(ComplianceEngine.Evaluate(null, policy).Finding.Reason, Is.EqualTo(FieldMissing));
            Assert.Throws<ArgumentNullException>(() => ComplianceEngine.EvaluateParsed(null!, policy));
            var expression = Parse("MIT");
            using(var cancellation = new CancellationTokenSource()) {
                cancellation.Cancel();
                var error = Assert.Throws<OperationCanceledException>(() =>
                    ComplianceEngine.EvaluateParsed(expression, policy, cancellationToken: cancellation.Token));
                Assert.That(error!.CancellationToken, Is.EqualTo(cancellation.Token));
            }
        }
        static SpdxParseLimitExceeded AssertLimit(string text, CompliancePolicy policy, SpdxParseLimitKind kind,
            int ceiling, int total) {
            var parsed = ComplianceEngine.EvaluateParsed(Parse(text), policy);
            var direct = ComplianceEngine.Evaluate(text, policy);
            foreach(var evaluation in new[] { parsed, direct }) {
                Assert.That(evaluation.Finding.Decision, Is.EqualTo(Unknown));
                Assert.That(evaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
                Assert.That(evaluation.IsComplete, Is.False);
                Assert.That(evaluation.GetActionSummary().CurrentActions, Is.Empty);
                Assert.That(evaluation.GetActionSummary().BranchConditions, Is.Empty);
            }
            var limit = parsed.Finding.Diagnostics.Single().Limit!;
            Assert.That(limit.Kind, Is.EqualTo(kind));
            Assert.That(limit.Limit, Is.EqualTo(ceiling));
            Assert.That(limit.Observed, Is.EqualTo(total));
            Assert.That(limit.Measurement, Is.EqualTo(SpdxParseLimitMeasurement.Exact));
            return limit;
        }
        static string NestedMit(int depth) {
            return new string('(', depth) + "MIT" + new string(')', depth);
        }
        static SpdxParsedExpression Parse(string source) {
            var parse = SpdxExpressionParser.Parse(source, LargerBudgets);
            Assert.That(parse.Status, Is.EqualTo(SpdxParseStatus.Success));
            return parse.Expression!;
        }
    }
}
