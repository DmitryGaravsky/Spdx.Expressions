using System.Linq;
using System.Text.Json;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class TermAliasTests {
        const string Historical = "GPL-2.0-with-classpath-exception";
        const string Pair = "GPL-2.0-only WITH Classpath-exception-2.0";
        const string SecondException = Historical + " WITH LLVM-exception";
        const string AliasPolicy = """
            {"schemaVersion":2,"id":"migration","allow":["MIT","GPL-2.0-or-later","GPL-2.0-only"],
             "termAliases":{"gpl-2.0+":"GPL-2.0-or-later","GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"}}
            """;
        [Test]
        public void B04ExactPlusAndHistoricalPairUseEffectiveRules() {
            var policy = Fixtures.Policy(AliasPolicy);
            var plus = ComplianceEngine.Evaluate(" \r\ngPl-2.0+ ", policy).Finding;
            Assert.That((plus.Decision, plus.Reason, plus.Operand), Is.EqualTo((Allow, ListedAllow, "gPl-2.0+")));
            Assert.That((plus.Span?.Start, plus.Span?.Length), Is.EqualTo((3, 8)));
            Assert.That(plus.CanonicalLicenseId, Is.EqualTo("GPL-2.0"));
            Assert.That(plus.TermAlias, Is.EqualTo(new ComplianceTermAlias("GPL-2.0+", "GPL-2.0+", "GPL-2.0-or-later", "GPL-2.0-or-later", true)));
            Assert.That(ComplianceEngine.Evaluate("GPL-2.0", policy).Finding.Reason, Is.EqualTo(DeprecatedId));
            var pair = ComplianceEngine.Evaluate(Historical, policy).Finding;
            Assert.That((pair.Decision, pair.Reason), Is.EqualTo((Review, PairUnlisted)));
            Assert.That(pair.TermAlias, Is.EqualTo(new ComplianceTermAlias(Historical, Historical, Pair, Pair, true)));
            var approved = Fixtures.Policy(AliasPolicy.Insert(AliasPolicy.Length - 1, ",\"allowExactPairs\":[\"" + Pair + "\"]"));
            Assert.That(ComplianceEngine.Evaluate(Historical, approved).Finding.Reason, Is.EqualTo(PairAllowed));
            Assert.That(ComplianceEngine.Evaluate(Historical.ToUpperInvariant(), approved).Finding.Operand, Is.EqualTo(Historical.ToUpperInvariant()));
        }
        [Test]
        public void SimpleAliasRewritesOnlyExactLeftAndRetainsExceptionAndSpans() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"left","allow":["GPL-2.0-only"],"termAliases":{"GPL-2.0":"GPL-2.0-only"},
                 "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"]}
                """);
            const string text = " \ngpl-2.0 WITH classpath-exception-2.0";
            var finding = ComplianceEngine.Evaluate(text, policy).Finding;
            Assert.That((finding.Decision, finding.Reason), Is.EqualTo((Allow, PairAllowed)));
            Assert.That(finding.TermAlias, Is.EqualTo(new ComplianceTermAlias("GPL-2.0 WITH Classpath-exception-2.0",
                "GPL-2.0", "GPL-2.0-only", Pair, true)));
            Assert.That((finding.LicenseSpan?.Start, finding.LicenseSpan?.Length), Is.EqualTo((2, 7)));
            Assert.That((finding.ExceptionSpan?.Start, finding.ExceptionSpan?.Length), Is.EqualTo((15, 23)));
            Assert.That(ComplianceEngine.Evaluate("GPL-2.0+", policy).Finding.Reason, Is.EqualTo(OrLaterUnlisted));
            var other = ComplianceEngine.Evaluate("GPL-2.0 WITH Other-Exception", policy).Finding;
            Assert.That(other.Reason, Is.EqualTo(PairUnlisted));
            Assert.That(other.TermAlias!.EffectiveTerm, Is.EqualTo("GPL-2.0-only WITH Other-Exception"));
        }
        [TestCase("GPL-2.0+", "GPL-2.0", "GPL-2.0")]
        [TestCase("GPL-2.0+", "gpl-2.0+", "GPL-2.0+")]
        [TestCase("GPL-2.0+ WITH LLVM-exception", "GPL-2.0-or-later WITH llvm-exception", "GPL-2.0-or-later WITH LLVM-exception")]
        [TestCase(Historical, Historical, Historical)]
        [TestCase(Historical, "GPL-2.0-only", "GPL-2.0-only")]
        [TestCase(Historical, "gpl-2.0-only WITH classpath-exception-2.0", Pair)]
        [TestCase(SecondException, SecondException, SecondException)]
        [TestCase(SecondException, Pair, Pair)]
        public void B06PresenceChecksOriginalAndEffectiveTermsAndBases(string term, string configured, string match) {
            var banned = JsonSerializer.Serialize(configured);
            var policy = Fixtures.Policy(AliasPolicy.Insert(AliasPolicy.Length - 1, ",\"profiles\":{\"strict\":[" + banned + "]}"));
            string text = $"MIT OR {term}";
            var finding = ComplianceEngine.Evaluate(text, policy, new() { Profile = "strict", SelectedBranch = "MIT" }).Finding;
            Assert.That((finding.Decision, finding.Reason, finding.ProhibitedTerm), Is.EqualTo((Deny, ProhibitedPresence, match)));
            Assert.That(finding.Span?.Start, Is.EqualTo(7));
            Assert.That(finding.Children[0].Reason, Is.EqualTo(ChoiceAllowed));
            Assert.That(finding.TermAlias, Is.Not.Null);
        }
        [Test]
        public void B06StackedExceptionProducesReviewEvenWhenMappedPairIsAllowed() {
            var policy = Fixtures.Policy(AliasPolicy.Insert(AliasPolicy.Length - 1, ",\"allowExactPairs\":[\"" + Pair + "\"]"));
            var finding = ComplianceEngine.Evaluate(SecondException, policy).Finding;
            Assert.That((finding.Decision, finding.Reason, finding.Operand), Is.EqualTo((Review, AliasExceptionConflict, SecondException)));
            Assert.That(finding.TermAlias, Is.EqualTo(new ComplianceTermAlias(SecondException, Historical, Pair, null, true)));
            Assert.That((finding.ExceptionSpan?.Start, finding.ExceptionSpan?.Length), Is.EqualTo((38, 14)));
        }
        [Test]
        public void PairDecisionIsSeparateFromItsBareRuleAndAllPresenceMatchesRemainVisible() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"pair","deny":["GPL-2.0-only"],"allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                 "profiles":{"strict":["GPL-2.0-with-classpath-exception","GPL-2.0-only","GPL-2.0-only WITH Classpath-exception-2.0"]}}
                """);
            Assert.That(ComplianceEngine.Evaluate(Historical, policy).Finding.Reason, Is.EqualTo(PairAllowed));
            var declaration = new ComplianceExpressionSource("declaration", SpdxExpressionParser.Parse(Historical).Expression!);
            var conclusion = new ComplianceExpressionSource("conclusion", SpdxExpressionParser.Parse("MIT").Expression!);
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Profile = "strict" });
            Assert.That(result.EffectiveFinding.ProhibitedTerm, Is.EqualTo(Historical));
            Assert.That(result.Causes.Where(cause => cause.ProhibitedTerm is not null).Select(cause => cause.ProhibitedTerm),
                Is.EqualTo(new[] { Historical, "GPL-2.0-only", Pair }));
        }
        [Test]
        public void HumanNameLookupAndTermRewriteRetainIndependentRuleEvidence() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"name","allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                 "profiles":{"strict":["GPL-2.0-only WITH Classpath-exception-2.0"]},
                 "namedLicenses":[{"names":["Reviewed Name"],"license":"GPL-2.0-with-classpath-exception"}]}
                """);
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{"license":{"name":"Reviewed Name"}}]}]}
                """)) {
                var legacy = CycloneDxComplianceAnalyzer.Analyze(stream, policy).Findings.Single().Evaluation;
                Assert.That(legacy.SourceText, Is.EqualTo("Reviewed Name"));
                Assert.That(legacy.Finding.Reason, Is.EqualTo(PairAllowed));
                Assert.That(legacy.Finding.AliasTarget, Is.EqualTo(Historical));
                Assert.That(legacy.Finding.TermAlias!.EffectiveTerm, Is.EqualTo(Pair));
                stream.Position = 0;
                var strict = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, new() { CheckAllEvidencePresence = true },
                    new() { Profile = "strict" });
                Assert.That(strict.Evidence.Single().EffectiveCause.ProhibitedTerm, Is.EqualTo(Pair));
            }
        }
        [Test]
        public void RegisteredNameKeepsFirstPresenceHitInLegacyAndAllHitsInDetailedAnalysis() {
            const string name = "Reviewed Name";
            const string pointer = "/components/0/licenses/0/license/name";
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"name-presence",
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                 "globalProhibitions":["GPL-2.0-only WITH Classpath-exception-2.0","GPL-2.0-only","GPL-2.0-with-classpath-exception"],
                 "namedLicenses":[{"names":["Reviewed Name"],"license":"GPL-2.0-with-classpath-exception"}]}
                """);
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{"license":{"name":"Reviewed Name"}}]}]}
                """)) {
                var legacy = CycloneDxComplianceAnalyzer.Analyze(stream, policy).Findings.Single().Evaluation;
                Assert.That(legacy.SourceText, Is.EqualTo(name));
                Assert.That(legacy.Finding.ProhibitedTerm, Is.EqualTo(Historical));
                stream.Position = 0;
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, new() { CheckAllEvidencePresence = true });
                var evidence = detailed.Evidence.Single();
                Assert.That(detailed.Report.Findings.Single().Evaluation.SourceText, Is.EqualTo(name));
                Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(pointer));
                Assert.That(evidence.EffectiveCause.ProhibitedTerm, Is.EqualTo(Historical));
                var hits = evidence.Causes.Where(cause => cause.Finding.Reason == ProhibitedPresence).ToArray();
                Assert.That(hits.Select(cause => cause.ProhibitedTerm), Is.EqualTo(new[] { Historical, "GPL-2.0-only", Pair }));
                Assert.That(hits.Select(cause => cause.Finding.ProhibitedTerm), Is.EqualTo(new[] { Historical, "GPL-2.0-only", Pair }));
                Assert.That(hits.Select(cause => cause.Pointer), Is.All.EqualTo(pointer));
                Assert.That(hits.Select(cause => cause.Finding.Operand), Is.All.EqualTo(name));
                foreach(var finding in hits.Select(cause => cause.Finding).Prepend(legacy.Finding)) {
                    Assert.That((finding.Decision, finding.Reason), Is.EqualTo((Deny, ProhibitedPresence)));
                    Assert.That(finding.AliasTarget, Is.EqualTo(Historical));
                    Assert.That(finding.TermAlias!.EffectiveTerm, Is.EqualTo(Pair));
                    Assert.That(finding.Kind, Is.Null);
                    Assert.That(finding.Span, Is.Null);
                    Assert.That(finding.LicenseSpan, Is.Null);
                    Assert.That(finding.ExceptionSpan, Is.Null);
                }
            }
        }
        [TestCase(""" "deny":["GPL-2.0"], "termAliases":{"GPL-2.0":"MIT"} """, "GPL-2.0", ListedDeny)]
        [TestCase(""" "deny":["MIT"], "termAliases":{"GPL-2.0":"MIT"} """, "GPL-2.0", ListedDeny)]
        [TestCase(""" "denyExactPairs":["GPL-2.0 WITH LLVM-exception"], "termAliases":{"GPL-2.0":"MIT"} """, "GPL-2.0 WITH LLVM-exception", PairDenied)]
        [TestCase(""" "denyExactPairs":["MIT WITH LLVM-exception"], "termAliases":{"GPL-2.0":"MIT"} """, "GPL-2.0 WITH LLVM-exception", PairDenied)]
        [TestCase(""" "denyExactPairs":["MIT WITH LLVM-exception"], "termAliases":{"GPL-2.0":"MIT WITH LLVM-exception"} """, "GPL-2.0", PairDenied)]
        public void B06RetainsOriginalAndEffectiveExplicitDenials(string properties, string text, ComplianceReason reason) {
            var policy = Fixtures.Policy($$"""{"schemaVersion":2,"id":"deny",{{properties}}}""");
            var finding = ComplianceEngine.Evaluate(text, policy).Finding;
            Assert.That((finding.Decision, finding.Reason), Is.EqualTo((Deny, reason)));
            Assert.That(finding.TermAlias, Is.Not.Null);
        }
        [TestCase(""" "termAliases":null """)]
        [TestCase(""" "termAliases":[] """)]
        [TestCase(""" "termAliases":{"GPL-2.0":null} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT","gpl-2.0":"ISC"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0+":"GPL-2.0+","+":"MIT"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0+":"gpl-2.0+"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"GPL-3.0","GPL-3.0":"GPL-2.0"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"GPL-3.0","GPL-3.0":"MIT"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"GPL-3.0 WITH LLVM-exception","GPL-3.0":"MIT"} """)]
        [TestCase(""" "termAliases":{"Unknown-License":"MIT"} """)]
        [TestCase(""" "termAliases":{"MIT":"ISC"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0 WITH LLVM-exception":"MIT"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT WITH Not-An-Exception"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"Unknown-License"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"DocumentRef-X:LicenseRef-Y"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT OR ISC"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"(MIT)"} """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT"},"deny":["GPL-2.0"],"allow":["MIT"] """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT WITH LLVM-exception"},"allow":["GPL-2.0"],"denyExactPairs":["MIT WITH LLVM-exception"] """)]
        [TestCase(""" "termAliases":{"GPL-2.0":"MIT"},"denyExactPairs":["GPL-2.0 WITH LLVM-exception"],"allowExactPairs":["MIT WITH LLVM-exception"] """)]
        public void B06RejectsInvalidOrContradictoryAliasesAtomically(string properties) {
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy($$"""{"schemaVersion":2,"id":"invalid",{{properties}}}"""));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [TestCase(""" "termAliases":{} """)]
        [TestCase(""" "termAliases":null """)]
        [TestCase(""" "termCategories":{} """)]
        [TestCase(""" "profiles":{"default":["MIT WITH LLVM-exception"]} """)]
        public void NewTermRulesRequireSchemaTwo(string properties) {
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy($$"""{"schemaVersion":1,"id":"legacy",{{properties}}}"""));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [Test]
        public void AliasTargetNoticeRemainsAnIndependentCondition() {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"delivery","termAliases":{"GPL-2.0":"OFL-1.1"},
                 "notice":{"license":"OFL-1.1","file":"notes/NOTICE","sha256":"{{Fixtures.NoticeDigest}}"} }
                """);
            var first = ComplianceEngine.Evaluate("GPL-2.0", policy);
            var notice = first.GetActionSummary().CurrentActions.Single();
            Assert.That((first.Finding.Decision, first.Finding.Reason), Is.EqualTo((Conditional, NoticeUnverified)));
            Assert.That((notice.Span?.Start, notice.Span?.Length), Is.EqualTo((0, 7)));
            var context = new ComplianceContext { Delivery = new("artifact", true, [new("notes/NOTICE", Fixtures.NoticeDigest)]) };
            Assert.That(ComplianceEngine.Evaluate("GPL-2.0", policy, context).Finding.Reason, Is.EqualTo(NoticeVerified));
        }
        [Test]
        public void KeepingBothPolicyTermsAllowedCannotCreateStructuralProof() {
            var policy = Fixtures.Policy(AliasPolicy.Insert(AliasPolicy.Length - 1, ",\"allowExactPairs\":[\"" + Pair + "\"]"));
            const string text = " \r\nMIT OR GPL-2.0-with-classpath-exception";
            var expression = SpdxExpressionParser.Parse(text).Expression!;
            var declaration = new ComplianceExpressionSource("declaration", expression);
            var conclusion = new ComplianceExpressionSource("conclusion", SpdxExpressionParser.Parse(Pair).Expression!);
            var supplied = new ConclusionSelection("declaration", new(text, [new(3, 39, 1)]));
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                trustMode: ConclusionTrustMode.AcceptUniqueSelection, selection: supplied);
            Assert.That(result.DeclarationEvaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            Assert.That(result.ConcludedEvaluation.Finding.Reason, Is.EqualTo(PairAllowed));
            Assert.That(result.Comparison.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.Comparison.Residual!.FormatResidual(), Is.EqualTo(Historical));
            Assert.That(result.Agreement, Is.EqualTo(ConclusionAgreement.Unresolved));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            var inferred = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                trustMode: ConclusionTrustMode.AcceptUniqueSelection);
            Assert.That(inferred.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.Incompatible));
            Assert.That(inferred.Comparison.InferredSelection, Is.Null);
        }
        [Test]
        public void WholeCycloneDxEvidenceReportsMappedPresenceHitOnAnObservation() {
            var policy = Fixtures.Policy(AliasPolicy.Insert(AliasPolicy.Length - 1, ",\"profiles\":{\"default\":[\"" + Pair + "\"]}"));
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"component","type":"library",
                  "licenses":[{"license":{"id":"MIT"}}],
                  "evidence":{"licenses":[{"expression":" MIT OR GPL-2.0-with-classpath-exception "}]}}]}
                """)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, new() { CheckAllEvidencePresence = true });
                var cause = report.Evidence.Single().EffectiveCause;
                Assert.That(cause.Pointer, Is.EqualTo("/components/0/evidence/licenses/0/expression"));
                Assert.That(cause.ProhibitedTerm, Is.EqualTo(Pair));
                Assert.That((cause.Finding.Span?.Start, cause.Finding.Span?.Length), Is.EqualTo((8, 32)));
                Assert.That(cause.Finding.TermAlias!.OriginalTerm, Is.EqualTo(Historical));
            }
        }
        [Test]
        public void OriginalFindingsKeepTheSchemaOneJsonShape() {
            var finding = ComplianceEngine.Evaluate("GPL-2.0-only WITH Classpath-exception-2.0", Fixtures.Policy()).Finding;
            using(var json = JsonDocument.Parse(JsonSerializer.Serialize(finding))) {
                Assert.That(json.RootElement.TryGetProperty("TermAlias", out _), Is.False);
                Assert.That(json.RootElement.TryGetProperty("ProhibitedTerm", out _), Is.False);
            }
        }
    }
}
