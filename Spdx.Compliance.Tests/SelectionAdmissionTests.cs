using System;
using System.Linq;
using System.Text.Json;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;
using static Spdx.Expressions.SpdxParseLimitKind;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class SelectionAdmissionTests {
        const string Original = "MIT OR ISC";
        static readonly SpdxParseOptions Expanded = new() {
            MaxIdentifierLength = 257,
            MaxTokens = 16_385,
            MaxNodes = 8_193,
            MaxParenthesisDepth = 65
        };
        [Test]
        public void AppliesSelectionOnlyAfterNativeAdmission(
            [Values(InputLength, IdentifierLength, Tokens, Nodes, ParenthesisDepth)] SpdxParseLimitKind kind,
            [Values(-1, 0, 1)] int difference, [Values(1, 2)] int schema) {
            int limit = kind switch {
                InputLength => 24,
                IdentifierLength => 256,
                Tokens => 16_384,
                Nodes => 8_192,
                ParenthesisDepth => 64,
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };
            int observed = limit + difference;
            string text = Source(kind, observed);
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":{{schema}},"id":"selection-admission","allow":["MIT"],"maxExpressionCharacters":{{(kind == InputLength ? limit : 65_536)}}}
                """);
            var parse = SpdxExpressionParser.Parse(text, Expanded);
            Assert.That(parse.Status, Is.EqualTo(SpdxParseStatus.Success));
            int start = text.IndexOf("MIT", StringComparison.Ordinal);
            int length = text.TrimEnd(')').Length - start;
            var entry = new OrSelection(start, length, 0);
            var correct = new OrSelectionSet(new string(text.AsSpan()), [entry]);
            var stale = new OrSelectionSet(text[..start] + "mit" + text[(start + 3)..], [entry]);
            (string Name, ComplianceContext Context, ComplianceReason Admitted, bool KnownMismatch)[] cases = [
                ("no selection", new(), ChoiceRequired, false),
                ("empty", new() { OrSelections = new(text, []) }, ChoiceRequired, false),
                ("matching", new() { OrSelections = correct }, ChoiceAllowed, false),
                ("stale", new() { OrSelections = stale }, SelectionMismatch, true),
                ("coordinates", new() { OrSelections = new(text, [entry with { Length = length - 1 }]) }, SelectionMismatch, false),
                ("index", new() { OrSelections = new(text, [entry with { OperandIndex = int.MaxValue }]) }, SelectionMismatch, false),
                ("repeated", new() { OrSelections = new(text, [entry, entry]) }, SelectionMismatch, false),
                ("legacy", new() { SelectedBranch = "MIT" }, ChoiceAllowed, false),
                ("unmatched legacy", new() { SelectedBranch = "ISC+" }, SelectionMismatch, false),
                ("mixed", new() { OrSelections = correct, SelectedBranch = "MIT" }, SelectionMismatch, true)
            ];
            foreach(var (name, context, admitted, knownMismatch) in cases) {
                var direct = ComplianceEngine.Evaluate(text, policy, context);
                var parsed = ComplianceEngine.EvaluateParsed(parse.Expression!, policy, context);
                foreach(var result in new[] { direct, parsed }) {
                    bool exceeds = difference > 0;
                    Assert.That(result.IsComplete, Is.EqualTo(!exceeds), name);
                    var reason = !exceeds ? admitted : knownMismatch ? SelectionMismatch : LimitExceeded;
                    Assert.That(result.Finding.Reason, Is.EqualTo(reason), name);
                    if(!exceeds)
                        continue;
                    Assert.That(result.Finding.Decision, Is.EqualTo(knownMismatch ? Invalid : Unknown), name);
                    var failure = knownMismatch ? result.Finding.Children.Single() : result.Finding;
                    Assert.That(failure.Reason, Is.EqualTo(LimitExceeded), name);
                    var diagnostic = failure.Diagnostics.Single().Limit!;
                    Assert.That((diagnostic.Kind, diagnostic.Limit, diagnostic.Observed), Is.EqualTo((kind, limit, observed)), name);
                    Assert.That(result.GetActionSummary().CurrentActions, Is.Empty, name);
                    Assert.That(result.GetActionSummary().BranchConditions, Is.Empty, name);
                }
            }
        }
        [Test]
        public void CycloneDxUsesTheSameSelectionAdmissionInBothAnalysisModes(
            [Values("expression", "id", "name")] string field, [Values] bool stale) {
            const string text = "Apache-2.0";
            string slot = field == "expression" ? $$"""{"expression":"{{text}}"}""" : $$$"""{"license":{"{{{field}}}":"{{{text}}}"}}""";
            string document = $$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{{slot}}]}]}
                """;
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"short-selection","maxExpressionCharacters":3}""");
            var context = new ComplianceContext { OrSelections = new(stale ? "apache-2.0" : text, []) };
            using(var stream = Fixtures.Json(document)) {
                var simple = CycloneDxComplianceAnalyzer.Analyze(stream, policy, contextForComponent: _ => context);
                stream.Position = 0;
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, contextForComponent: _ => context);
                var first = simple.Findings.Single().Evaluation;
                var second = detailed.Report.Findings.Single().Evaluation;
                foreach(var result in new[] { first, second }) {
                    Assert.That(result.IsComplete, Is.False);
                    Assert.That(result.Finding.Reason, Is.EqualTo(stale ? SelectionMismatch : LimitExceeded));
                    Assert.That(result.Finding.Decision, Is.EqualTo(stale ? Invalid : Unknown));
                    Assert.That(result.GetActionSummary().CurrentActions, Is.Empty);
                }
                Assert.That(detailed.Evidence.Single().Causes.Any(cause => cause.Finding.Reason == LimitExceeded), Is.True);
                Assert.That(JsonSerializer.Serialize(first.Finding), Is.EqualTo(JsonSerializer.Serialize(second.Finding)));
            }
        }
        [Test]
        public void AnUnadmittedRequestDoesNotEnableInference([Values] ConclusionTrustMode trust) {
            var primary = LicenseEvidence.FromExpression("p", Original);
            var conclusion = LicenseEvidence.FromExpression("c", "MIT") with { Role = LicenseEvidenceRole.Concluded };
            var selection = new ConclusionSelection("p", new(Original, []));
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"evidence-selection","allow":["MIT"]}""");
            var result = ComplianceEngine.EvaluateEvidence(primary, policy,
                options: new() { Conclusion = conclusion, Selection = selection, TrustMode = trust },
                limits: new() { MaxLicenseEvidenceCharacters = 15 });
            Assert.That(result.Primary!.Evaluation!.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(result.ConclusionSource!.Evaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.HasRequestedSelection, Is.True);
            Assert.That(result.RequestedSelection, Is.Null);
            Assert.That(result.Conclusion, Is.Null);
            Assert.That(result.BaseEvaluation, Is.Null);
            Assert.That(result.Coverage.IsEvaluationComplete, Is.True);
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(result.Causes.Any(cause => cause.Finding.Reason == SelectionMismatch), Is.False);
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
        }
        [Test]
        public void ReplayRemainsUnconfirmedWhileEvidenceBudgetsInterruptIt([Values] ConclusionTrustMode trust,
            [Values(LicenseEvidenceLimitKind.EvaluationWork, LicenseEvidenceLimitKind.ProjectedCharacters)] LicenseEvidenceLimitKind kind) {
            const string text = "MIT OR GPL-3.0-only";
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"evidence-selection","allow":["MIT"],"deny":["GPL-3.0-only"]}
                """);
            var primary = LicenseEvidence.FromExpression("p", text);
            var conclusion = LicenseEvidence.FromExpression("c", "MIT") with { Role = LicenseEvidenceRole.Concluded };
            (ConclusionSelection? Selection, ComplianceReason CompleteReason, bool KnownMismatch)[] cases = [
                (null, trust == ConclusionTrustMode.Audit ? SourceConflict : ChoiceAllowed, false),
                (new("p", new(text, [])), SourceConflict, false),
                (new("p", new(text, [new(0, 19, 0)])), ChoiceAllowed, false),
                (new("p", new(text, [new(0, 19, 1)])), SourceConflict, false),
                (new("p", new(text, [new(0, 19, 2)])), SelectionMismatch, false),
                (new("other", new(text, [])), SelectionMismatch, true)
            ];
            foreach(var (selection, reason, knownMismatch) in cases) {
                bool sawInterruption = false;
                bool sawCompletion = false;
                for(int ceiling = 1; ceiling <= 100; ceiling++) {
                    var limits = kind == LicenseEvidenceLimitKind.EvaluationWork
                        ? new ComplianceLimits { MaxLicenseEvidenceWork = ceiling }
                        : new() { MaxLicenseEvidenceProjectedCharacters = ceiling };
                    var options = new LicenseEvidenceOptions { Conclusion = conclusion, Selection = selection, TrustMode = trust };
                    var result = ComplianceEngine.EvaluateEvidence(primary, policy, options: options, limits: limits);
                    Assert.That(result.HasRequestedSelection, Is.EqualTo(selection is not null));
                    if(selection is not null)
                        Assert.That(result.Conclusion?.Comparison.InferredSelection, Is.Null);
                    if(knownMismatch && result.Primary is not null && result.RequestedSelection is not null)
                        Assert.That(result.Causes.Any(cause => cause.Finding.Reason == SelectionMismatch), Is.True);
                    if(result.IsComplete) {
                        Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
                        sawCompletion = true;
                        break;
                    }
                    sawInterruption = true;
                    Assert.That(result.Causes.Any(cause => cause.Limit?.Kind == kind), Is.True);
                    Assert.That(result.BaseEvaluation, Is.Null);
                    Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.AnyOf(Unknown, Invalid));
                    Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
                    Assert.That(result.EffectiveEvaluation.GetActionSummary().CurrentActions, Is.Empty);
                    Assert.That(result.EffectiveEvaluation.GetActionSummary().BranchConditions, Is.Empty);
                }
                Assert.That(sawInterruption && sawCompletion, Is.True);
            }
        }
        static string Source(SpdxParseLimitKind kind, int measured) {
            switch(kind) {
                case InputLength:
                    return Original.PadLeft(measured);
                case IdentifierLength:
                    return "MIT OR " + new string('x', measured);
                case Tokens:
                    const int arms = 5_463;
                    int suffixed = measured - (arms * 2 - 1);
                    return "MIT OR " + string.Join(" OR ", Enumerable.Repeat("M+", suffixed).Concat(Enumerable.Repeat("M", arms - 1 - suffixed)));
                case Nodes:
                    return "MIT OR " + string.Join(" OR ", Enumerable.Repeat("M", measured - 2));
                case ParenthesisDepth:
                    return new string('(', measured) + Original + new string(')', measured);
                default:
                    throw new ArgumentOutOfRangeException(nameof(kind));
            }
        }
    }
}
