using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceActionKind;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ProfileNoticeTests {
        const string FirstDigest = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        const string SecondDigest = "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        const string Shared = "licenses/NOTICE";
        const string Extras = "licenses/Extra.txt";
        const string Choice = "MIT OR Apache-2.0";
        const string Pair = "Apache-2.0 WITH LLVM-exception";
        [Test]
        public void FlatOverridesReplaceEachListAndInheritFromTheBasePolicy() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"profiles","allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"],
                 "allowExactPairs":["Apache-2.0 WITH LLVM-exception"],
                 "denyExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
                 "preferredLicenses":["Apache-2.0","MIT"],
                 "profiles":{"default":{"allow":["BSD-3-Clause"],"preferredLicenses":["BSD-3-Clause"],"prohibitions":["MIT"]},
                             "inherits":{},"restricted":{"allow":[],"deny":[],"allowExactPairs":[],"denyExactPairs":[]},
                             "pair-denial":{"allowExactPairs":[],"denyExactPairs":["Apache-2.0 WITH LLVM-exception"]},
                             "new-rank":{"preferredLicenses":["MIT"]},"silent":{"preferredLicenses":[]}}}
                """);
            Assert.That(policy.PreferredLicenses.LicenseIds, Is.EqualTo(new[] { "BSD-3-Clause" }));
            Assert.That(ComplianceEngine.Evaluate("MIT", policy).Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(ComplianceEngine.Evaluate("BSD-3-Clause", policy).EffectiveProfile, Is.EqualTo("default"));
            Assert.That(Evaluate("MIT", policy, "inherits").Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(Evaluate("GPL-3.0-only", policy, "inherits").Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(Evaluate(Pair, policy, "inherits").Finding.Reason, Is.EqualTo(PairAllowed));
            Assert.That(Evaluate("GPL-2.0-only WITH Classpath-exception-2.0", policy, "inherits").Finding.Reason, Is.EqualTo(PairDenied));
            Assert.That(Evaluate("MIT", policy, "restricted").Finding.Reason, Is.EqualTo(NoPolicyRule));
            Assert.That(Evaluate("GPL-3.0-only", policy, "restricted").Finding.Reason, Is.EqualTo(NoPolicyRule));
            Assert.That(Evaluate("GPL-2.0-only WITH Classpath-exception-2.0", policy, "restricted").Finding.Reason, Is.EqualTo(PairUnlisted));
            Assert.That(Evaluate(Pair, policy, "restricted").Finding.Reason, Is.EqualTo(PairUnlisted));
            Assert.That(Evaluate(Pair, policy, "pair-denial").Finding.Reason, Is.EqualTo(PairDenied));
            Assert.That(Advice(policy, "inherits").Recommendation!.LicenseId, Is.EqualTo("Apache-2.0"));
            Assert.That(Advice(policy, "new-rank").Recommendation!.LicenseId, Is.EqualTo("MIT"));
            Assert.That(Advice(policy, "silent").Status, Is.EqualTo(ComplianceRecommendationStatus.Disabled));
            Assert.That(Advice(policy, "silent", new(["Apache-2.0"])).Recommendation!.LicenseId, Is.EqualTo("Apache-2.0"));
        }
        [Test]
        public void GlobalPresenceSurvivesEmptyListsDiscardedRoutesAndUnknownProfiles() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"global","allow":["MIT"],"globalProhibitions":["GPL-2.0-or-later"],
                 "termAliases":{"GPL-2.0+":"GPL-2.0-or-later"},
                 "profiles":{"copies":{"deny":[],"prohibitions":[]},"local":["Apache-2.0"]}}
                """);
            const string text = "MIT OR GPL-2.0+";
            foreach(string name in new[] { "default", "copies", "local", "Copies" }) {
                var context = new ComplianceContext { Profile = name, OrSelections = new(text, [new(0, 15, 0)]) };
                var assessment = ComplianceEngine.EvaluateParsed(Parse(text), policy, context);
                Assert.That(assessment.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                Assert.That(assessment.Finding.ProhibitedTerm, Is.EqualTo("GPL-2.0-or-later"));
                var span = assessment.Finding.Span!.Value;
                Assert.That((span.Start, span.Length), Is.EqualTo((7, 8)));
                Assert.That(assessment.GetActionSummary().CurrentActions, Is.Empty);
                Assert.That(assessment.EffectiveProfile, Is.EqualTo(name == "Copies" ? null : name));
            }
            Assert.That(Evaluate("MIT", policy, "Copies").Finding.Reason, Is.EqualTo(ProfileUnconfigured));
            Assert.That(Evaluate("MIT OR (", policy, "Copies").Finding.Decision, Is.EqualTo(Invalid));
            Assert.That(Evaluate("Apache-2.0", policy, "local").Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(Evaluate("Apache-2.0", policy, "copies").Finding.Reason, Is.EqualTo(NoPolicyRule));
        }
        [TestCase(1, "\"profiles\":{\"custom\":{}}")]
        [TestCase(1, "\"globalProhibitions\":null")]
        [TestCase(1, "\"notices\":[]")]
        [TestCase(2, "\"globalProhibitions\":null")]
        [TestCase(2, "\"globalProhibitions\":[\"MIT\",\"mit\"]")]
        [TestCase(2, "\"globalProhibitions\":[\"MIT OR Apache-2.0\"]")]
        [TestCase(2, "\"profiles\":{\"x\":[]}")]
        [TestCase(2, "\"profiles\":{\"x\":null}")]
        [TestCase(2, "\"profiles\":{\"x\":[1]}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"extends\":\"default\"}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"other\":[]}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"allow\":null}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"allow\":[\"MIT\"],\"allow\":[]}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"allow\":[\"MIT\",\"mit\"]}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"allow\":[\"LicenseRef-X\"]}}")]
        [TestCase(2, "\"profiles\":{\"x\":{\"preferredLicenses\":[\"MIT\",\"mit\"]}}")]
        [TestCase(2, "\"allow\":[\"MIT\"],\"profiles\":{\"x\":{\"deny\":[\"mit\"]}}")]
        [TestCase(2, "\"denyExactPairs\":[\"Apache-2.0 WITH LLVM-exception\"],\"profiles\":{\"x\":{\"allowExactPairs\":[\"Apache-2.0 WITH llvm-exception\"]}}")]
        [TestCase(2, "\"termAliases\":{\"GPL-2.0+\":\"GPL-2.0-or-later\"},\"deny\":[\"GPL-2.0+\"],\"profiles\":{\"x\":{\"allow\":[\"GPL-2.0-or-later\"]}}")]
        public void InvalidOverrideOrGlobalConfigurationFailsAtomically(int schema, string fields) {
            string json = $$"""{"schemaVersion":{{schema}},"id":"invalid",{{fields}} }""";
            var failure = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(json));
            Assert.That(failure!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [TestCase(false, false, false, Conditional, NoticeUnverified, NoticeUnverified, NoticeUnverified, 2)]
        [TestCase(false, true, false, Conditional, NoticeUnverified, NoticeVerified, NoticeUnverified, 1)]
        [TestCase(true, true, false, Deny, NoticeMissing, NoticeVerified, NoticeMissing, 0)]
        [TestCase(true, false, true, Deny, NoticeMismatch, NoticeMissing, NoticeMismatch, 0)]
        [TestCase(false, false, true, Deny, NoticeMismatch, NoticeUnverified, NoticeMismatch, 1)]
        [TestCase(true, true, true, Allow, NoticeVerified, NoticeVerified, NoticeVerified, 0)]
        public void EveryRequirementCarriesItsIndependentResult(bool complete, bool shared, bool extras,
            ComplianceDecision decision, ComplianceReason reason, ComplianceReason first, ComplianceReason second, int pending) {
            var entries = new List<KeyValuePair<string, string>>();
            if(shared)
                entries.Add(new(Shared, FirstDigest.ToUpperInvariant()));
            if(extras)
                entries.Add(new(Extras, shared ? SecondDigest : FirstDigest));
            var delivery = new NoticeDelivery("artifact-1", complete, entries);
            var evaluation = Evaluate("mit", NoticesPolicy(), "default", delivery);
            var finding = evaluation.Finding;
            Assert.That(finding.Decision, Is.EqualTo(decision));
            Assert.That(finding.Reason, Is.EqualTo(reason));
            Assert.That(finding.Notice, Is.Null);
            var notices = finding.NoticeRequirements!.Value;
            Assert.That(notices.Select(item => item.Status), Is.EqualTo(new[] { first, second }));
            Assert.That(notices.Select(item => item.ConfiguredTerm), Is.EqualTo(new[] { "MIT", "MIT" }));
            Assert.That(notices[0].Notice, Is.EqualTo(new NoticeFinding("artifact-1", Shared, FirstDigest,
                shared ? FirstDigest : null, complete)));
            Assert.That(notices[1].Notice, Is.EqualTo(new NoticeFinding("artifact-1", Extras, SecondDigest,
                extras ? shared ? SecondDigest : FirstDigest : null, complete)));
            Assert.That(evaluation.GetActionSummary().CurrentActions, Has.Length.EqualTo(pending));
        }
        [Test]
        public void SharesOneFileActionAndPreservesCurrentAndContingentOccurrences() {
            var policy = NoticesPolicy();
            const string text = "(MIT OR Apache-2.0) AND BSD-3-Clause";
            var result = Evaluate(text, policy, "default", new("sku", false, []));
            var summary = result.GetActionSummary();
            Assert.That(summary.CurrentActions.Select(action => action.Kind), Is.EqualTo(new[] { RecordChoice, VerifyNotice }));
            var shared = summary.CurrentActions[1];
            Assert.That(shared.Finding.Notice!.File, Is.EqualTo(Shared));
            var span = shared.Span!.Value;
            Assert.That((span.Start, span.Length), Is.EqualTo((24, 12)));
            var sources = shared.NoticeSources!.Value;
            Assert.That(sources.Select(s => s.Finding.Span!.Value.Start), Is.EqualTo(new[] { 1, 8, 24 }));
            Assert.That(sources.Select(s => s.Requirement.ConfiguredTerm), Is.EqualTo(new[] { "MIT", "Apache-2.0", "BSD-3-Clause" }));
            Assert.That(sources[0].RequiredChoices, Is.EqualTo(new OrSelection[] { new(1, 17, 0) }));
            Assert.That(sources[1].RequiredChoices, Is.EqualTo(new OrSelection[] { new(1, 17, 1) }));
            Assert.That(sources[2].RequiredChoices, Is.Empty);
            var extras = summary.BranchConditions.Single();
            Assert.That(extras.RequiredChoices, Is.EqualTo(sources[0].RequiredChoices));
            Assert.That(extras.Action.Finding.Notice!.File, Is.EqualTo(Extras));
            var choiceOnly = Evaluate(Choice, policy, "default").GetActionSummary();
            Assert.That(choiceOnly.BranchConditions.Select(c => c.Action.Finding.Notice!.File), Is.EqualTo(new[] { Shared, Extras }));
            Assert.That(choiceOnly.BranchConditions[0].Action.NoticeSources!.Value.Select(s => s.RequiredChoices[0].OperandIndex),
                Is.EqualTo(new[] { 0, 1 }));
            var selected = ComplianceEngine.Evaluate(Choice, policy, new() { OrSelections = new(Choice, [new(0, 17, 1)]) });
            Assert.That(selected.GetActionSummary().CurrentActions.Single().NoticeSources!.Value.Single().Finding.Operand, Is.EqualTo("Apache-2.0"));
            Assert.That(selected.GetActionSummary().BranchConditions, Is.Empty);
            Assert.That(selected.Finding.Children[0].NoticeRequirements!.Value, Has.Length.EqualTo(2));
            var repeated = Evaluate("Apache-2.0 AND MIT AND Apache-2.0", policy, "default").GetActionSummary();
            Assert.That(repeated.CurrentActions.Select(a => a.Finding.Notice!.File), Is.EqualTo(new[] { Shared, Extras }));
            Assert.That(repeated.CurrentActions[0].NoticeSources!.Value.Select(s => s.Finding.Span!.Value.Start),
                Is.EqualTo(new[] { 0, 15, 23 }));
        }
        [Test]
        public void InheritedNoticesCanBeClearedOrReplacedAndStayDeliveryLocal() {
            var policy = NoticesPolicy();
            var baseDelivery = new NoticeDelivery("signed", true, [new(Shared, FirstDigest), new(Extras, SecondDigest)]);
            var otherDelivery = new NoticeDelivery("unsigned", true, [new(Shared, SecondDigest)]);
            var syntax = Parse("MIT");
            var profiles = new[] { "default", "inherited", "empty", "alternate", "absent" };
            var expected = new[] { NoticeVerified, NoticeVerified, ListedAllow, NoticeMismatch, ProfileUnconfigured };
            var outcomes = new (ComplianceReason Reason, string? Profile)[100];
            Parallel.For(0, outcomes.Length, i => {
                int index = i % profiles.Length;
                var result = ComplianceEngine.EvaluateParsed(syntax, policy, new() { Profile = profiles[index], Delivery = baseDelivery });
                outcomes[i] = (result.Finding.Reason, result.EffectiveProfile);
            });
            for(int i = 0; i < outcomes.Length; i++) {
                int index = i % profiles.Length;
                Assert.That(outcomes[i], Is.EqualTo((expected[index], index == 4 ? null : profiles[index])));
            }
            var alternate = Evaluate("MIT", policy, "alternate", otherDelivery);
            Assert.That(alternate.Finding.NoticeRequirements!.Value.Single().Notice.Delivery, Is.EqualTo("unsigned"));
            Assert.That(alternate.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(Evaluate("MIT", policy, "default", otherDelivery).Finding.Decision, Is.EqualTo(Deny));
            Assert.That(Evaluate(Pair, policy, "default", baseDelivery).Finding.Reason, Is.EqualTo(PairUnlisted));
        }
        [TestCase("[]", null)]
        [TestCase("""[null]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":[],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT","mit"],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT OR Apache-2.0"],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT"],"file":"../NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT"],"file":"NOTICE","sha256":"x"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT"],"file":"NOTICE","sha256":"DIGEST","unexpected":[]}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT"],"file":"NOTICE","sha256":"DIGEST"},{"terms":["Apache-2.0"],"file":"NOTICE","sha256":"OTHER"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["MIT"],"file":"NOTICE","sha256":"DIGEST"},{"terms":["MIT"],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["GPL-2.0+","GPL-2.0-or-later"],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        [TestCase("""[{"terms":["Apache-2.0 WITH LLVM-exception"],"file":"NOTICE","sha256":"DIGEST"}]""", CompliancePolicyError.InvalidPolicy)]
        public void NoticeRuleShapeAndDigestConsistencyAreChecked(string rules, CompliancePolicyError? error) {
            rules = rules.Replace("DIGEST", FirstDigest, StringComparison.Ordinal).Replace("OTHER", SecondDigest, StringComparison.Ordinal);
            string policy = $$"""
                {"schemaVersion":2,"id":"invalid","termAliases":{"GPL-2.0+":"GPL-2.0-or-later"},"notices":{{rules}} }
                """;
            if(error is null)
                Assert.That(Fixtures.Policy(policy).Identity.Id, Is.EqualTo("invalid"));
            else
                Assert.That(Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(policy))!.Error, Is.EqualTo(error));
        }
        [Test]
        public void MergedNoticeCompatibilityAndWorkCeilingsAreValidatedDuringLoading() {
            string mergedDenial = $$"""
                {"schemaVersion":2,"id":"invalid","notices":[{"terms":["MIT"],"file":"NOTICE","sha256":"{{FirstDigest}}"}],
                 "profiles":{"denied":{"deny":["MIT"]} } }
                """;
            Assert.That(Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(mergedDenial))!.Error,
                Is.EqualTo(CompliancePolicyError.InvalidPolicy));
            var cleared = Fixtures.Policy(mergedDenial.Replace("\"deny\":[\"MIT\"]", "\"deny\":[\"MIT\"],\"notices\":[]", StringComparison.Ordinal));
            Assert.That(Evaluate("MIT", cleared, "denied").Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(Assert.Throws<CompliancePolicyException>(() => NoticesPolicy(new() { MaxNoticeRequirementsPerTerm = 1 }))!.Error,
                Is.EqualTo(CompliancePolicyError.InputLimit));
            Assert.That(Assert.Throws<CompliancePolicyException>(() => NoticesPolicy(new() { MaxEffectivePolicyChecks = 1 }))!.Error,
                Is.EqualTo(CompliancePolicyError.InputLimit));
            Assert.That(NoticesPolicy(new() { MaxNoticeRequirementsPerTerm = 2 }).Identity.SchemaVersion, Is.EqualTo(2));
            using(var cancel = new CancellationTokenSource()) {
                cancel.Cancel();
                Assert.That(Assert.Throws<OperationCanceledException>(() => ComplianceEngine.Evaluate("MIT", cleared,
                    cancellationToken: cancel.Token))!.CancellationToken, Is.EqualTo(cancel.Token));
            }
        }
        [Test]
        public void ExactAliasesCategoriesAndRankingUseTheEffectiveNoticeChecks() {
            const string legacy = "GPL-2.0-with-classpath-exception";
            const string canonical = "GPL-2.0-only WITH Classpath-exception-2.0";
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"aliases","allow":["MIT"],
                 "allowExactPairs":["{{canonical}}"],"preferredLicenses":["GPL-2.0-or-later","MIT"],
                 "termAliases":{"{{legacy}}":"{{canonical}}","GPL-2.0+":"GPL-2.0-or-later"},
                 "termCategories":{"{{canonical}}":["exact"],"GPL-2.0-only":["base"]},
                 "notices":[{"terms":["{{legacy}}","GPL-2.0-or-later"],"file":"{{Shared}}","sha256":"{{FirstDigest}}"}]}
                """);
            var complete = new NoticeDelivery("complete", true, [new(Shared, FirstDigest)]);
            var analysis = ComplianceEngine.AnalyzeAlternatives(legacy, policy);
            Assert.That(analysis.Availability, Is.EqualTo(ComplianceRouteAvailability.RequiresEvidence));
            var match = analysis.Evaluation.Finding.NoticeRequirements!.Value.Single();
            Assert.That(match.ConfiguredTerm, Is.EqualTo(legacy));
            Assert.That(match.EffectiveTerm, Is.EqualTo(canonical));
            Assert.That(analysis.GetCategoryAnalysis().PossibleCategories, Is.EquivalentTo(new[] { "base", "exact" }));
            Assert.That(Evaluate(canonical, policy, "default", complete).Finding.Reason, Is.EqualTo(NoticeVerified));
            Assert.That(Evaluate("GPL-2.0-only", policy, "default", complete).Finding.Reason, Is.EqualTo(NoPolicyRule));
            var comparison = ComplianceEngine.CompareConclusion(new("old", Parse(legacy)), new("new", Parse(canonical)),
                SpdxLicenseRegistry.Default);
            Assert.That(comparison.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            const string ranked = "MIT OR GPL-2.0-or-later";
            Assert.That(ComplianceEngine.AnalyzeAlternatives(ranked, policy).GetRecommendation().Recommendation!.LicenseId, Is.EqualTo("MIT"));
            var ready = ComplianceEngine.AnalyzeAlternatives(ranked, policy, new() { Delivery = complete }).GetRecommendation();
            Assert.That(ready.Recommendation!.LicenseId, Is.EqualTo("GPL-2.0-or-later"));
            Assert.That(ready.Recommendation.Route.ReplayEvaluation.Finding.Decision, Is.EqualTo(Allow));
        }
        [Test]
        public void ComparisonAndCycloneDxUseTheSameProfileAndDeliveryWithoutCrossingOccurrences() {
            var policy = NoticesPolicy();
            var missing = new NoticeDelivery("partial", false, [new(Shared, FirstDigest)]);
            var declaration = new ComplianceExpressionSource("declaration", Parse(Choice));
            var conclusion = new ComplianceExpressionSource("conclusion", Parse("MIT"));
            var accepted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Profile = "inherited", Delivery = missing },
                ConclusionTrustMode.AcceptUniqueSelection);
            Assert.That(accepted.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(accepted.EffectiveFinding.Finding.Decision, Is.EqualTo(Conditional));
            Assert.That(accepted.ReplayEvaluation!.EffectiveProfile, Is.EqualTo("inherited"));
            Assert.That(accepted.GetActionSummary().CurrentActions.Single().Finding.Notice!.File, Is.EqualTo(Extras));
            var complete = new NoticeDelivery("ready", true, [new(Shared, FirstDigest), new(Extras, SecondDigest)]);
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                 {"name":"same","licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                  "evidence":{"licenses":[{"expression":"MIT OR Apache-2.0","acknowledgement":"declared"}]}},
                 {"name":"same","licenses":[{"license":{"id":"MIT"}}]},
                 {"name":"same","licenses":[{"license":{"name":"Friendly License"}}]}]}
                """)) {
                var detailed = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy,
                    new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection }, contextForComponent: occurrence =>
                    occurrence.Pointer == "/components/0" ? new() { Profile = "inherited", Delivery = missing } :
                        new() { Profile = "default", Delivery = complete });
                Assert.That(detailed.IsComplete, Is.True);
                Assert.That(detailed.Report.Findings.Select(f => f.Evaluation.Finding.Decision), Is.EqualTo(new[] { Conditional, Allow, Allow }));
                Assert.That(detailed.Report.Findings.Select(f => f.Evaluation.EffectiveProfile), Is.EqualTo(new[] { "inherited", "default", "default" }));
                Assert.That(detailed.Evidence[0].ActionSourcePointer, Is.EqualTo("/components/0/evidence/licenses/0/expression"));
                var action = detailed.Report.Findings[0].Evaluation.GetActionSummary().CurrentActions.Single();
                Assert.That(action.NoticeSources!.Value.Single().Requirement.Notice.Delivery, Is.EqualTo("partial"));
                Assert.That(detailed.Evidence[1].Sources[0].Evaluation.Finding.NoticeRequirements!.Value[0].Notice.Delivery, Is.EqualTo("ready"));
                Assert.That(detailed.Evidence[2].Sources[0].Evaluation.Finding.AliasTarget, Is.EqualTo("MIT"));
                Assert.That(stream.CanRead, Is.True);
            }
        }
        [Test]
        public void UnknownProfileKeepsGlobalBanInComparisonAndCycloneDxEvidence() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"global","allowExactPairs":["Apache-2.0 WITH LLVM-exception"],
                 "globalProhibitions":["Apache-2.0 WITH LLVM-exception"]}
                """);
            var context = new ComplianceContext { Profile = "absent" };
            var result = ComplianceEngine.EvaluateConclusion(new("original", Parse("MIT")), new("observed", Parse(Pair)), policy, context);
            Assert.That(result.EffectiveFinding.ProhibitedTerm, Is.EqualTo(Pair));
            Assert.That(result.EffectiveFinding.Source.Key, Is.EqualTo("observed"));
            Assert.That(result.DeclarationEvaluation.Finding.Reason, Is.EqualTo(ProfileUnconfigured));
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                 {"name":"one","licenses":[{"license":{"id":"MIT"}}],
                  "evidence":{"licenses":[{"expression":"Apache-2.0 WITH LLVM-exception"}]}}]}
                """)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, new() { CheckAllEvidencePresence = true }, context);
                var occurrence = report.Evidence.Single();
                Assert.That(occurrence.EffectiveCause.Pointer, Is.EqualTo("/components/0/evidence/licenses/0/expression"));
                Assert.That(occurrence.EffectiveCause.ProhibitedTerm, Is.EqualTo(Pair));
                Assert.That(report.Report.Findings.Single().Evaluation.EffectiveProfile, Is.Null);
                Assert.That(occurrence.ActionSourcePointer, Is.Null);
            }
        }
        [Test]
        public void LegacySingularNoticeAndPresenceArraysKeepTheirSemanticsAndJsonShape() {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":1,"id":"legacy","allow":["MIT"],"profiles":{"default":["MIT"],"other":["Apache-2.0"]},
                 "notice":{"license":"BSD-3-Clause","file":"{{Shared}}","sha256":"{{FirstDigest}}"} }
                """);
            Assert.That(ComplianceEngine.Evaluate("MIT", policy).Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(Evaluate("MIT", policy, "other").Finding.Reason, Is.EqualTo(ListedAllow));
            var result = Evaluate("BSD-3-Clause AND BSD-3-Clause", policy, "other");
            Assert.That(result.Finding.Children[0].Notice!.File, Is.EqualTo(Shared));
            var actions = result.GetActionSummary().CurrentActions;
            Assert.That(actions, Has.Length.EqualTo(2));
            Assert.That(JsonSerializer.Serialize(result), Does.Not.Contain("EffectiveProfile").And.Not.Contain("NoticeRequirements"));
            Assert.That(JsonSerializer.Serialize(actions), Does.Not.Contain("NoticeSources"));
        }
        [Test]
        public void SchemaTwoCanReplaceAnInheritedSingularNoticeWithPluralRules() {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"singular-migration",
                 "notice":{"license":"BSD-3-Clause","file":"{{Shared}}","sha256":"{{FirstDigest}}"},
                 "profiles":{"legacy":["MIT"],
                             "distribution":{"allow":["BSD-3-Clause"],
                                             "notices":[{"terms":["BSD-3-Clause"],"file":"{{Extras}}","sha256":"{{SecondDigest}}"}]} } }
                """);
            var supplied = new NoticeDelivery("artifact", true, [new(Shared, FirstDigest)]);
            var legacy = Evaluate("BSD-3-Clause", policy, "legacy", supplied);
            Assert.That(legacy.Finding.Reason, Is.EqualTo(NoticeVerified));
            Assert.That(legacy.Finding.Notice!.File, Is.EqualTo(Shared));
            var migrated = Evaluate("BSD-3-Clause", policy, "distribution", supplied);
            Assert.That(migrated.Finding.Reason, Is.EqualTo(NoticeMissing));
            Assert.That(migrated.Finding.NoticeRequirements!.Value.Single().Notice.File, Is.EqualTo(Extras));
            Assert.That(JsonSerializer.Serialize(migrated), Does.Contain("EffectiveProfile").And.Contain("NoticeRequirements"));
        }
        [Test]
        public void PlusRulesAndOrdinalPathsDoNotFallBackToTheBaseLicenseOrOtherSpelling() {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"plus","allow":["GPL-2.0+"],
                 "notices":[{"terms":["GPL-2.0+"],"file":"licenses/NOTICE","sha256":"{{FirstDigest}}"}]}
                """);
            var differentCase = new NoticeDelivery("lowercase", true, [new("licenses/notice", FirstDigest)]);
            var exact = new NoticeDelivery("exact", true, [new("licenses/NOTICE", FirstDigest)]);
            Assert.That(Evaluate("GPL-2.0+", policy, "default", differentCase).Finding.Reason, Is.EqualTo(NoticeMissing));
            Assert.That(Evaluate("GPL-2.0+", policy, "default", exact).Finding.Reason, Is.EqualTo(NoticeVerified));
            Assert.That(Evaluate("GPL-2.0", policy, "default", exact).Finding.NoticeRequirements, Is.Null);
        }
        static CompliancePolicy NoticesPolicy(ComplianceLimits? limits = null) {
            return Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"notices","allow":["MIT"],"namedLicenses":[{"names":["Friendly License"],"license":"MIT"}],
                 "notices":[{"terms":["MIT","Apache-2.0","BSD-3-Clause"],"file":"{{Shared}}","sha256":"{{FirstDigest}}"},
                            {"terms":["MIT"],"file":"{{Extras}}","sha256":"{{SecondDigest}}"}],
                 "profiles":{"inherited":{},"empty":{"notices":[]},
                             "alternate":{"notices":[{"terms":["MIT"],"file":"{{Shared}}","sha256":"{{SecondDigest}}"}]} } }
                """, limits: limits);
        }
        static ComplianceEvaluation Evaluate(string source, CompliancePolicy policy, string profile, NoticeDelivery? delivery = null) {
            return ComplianceEngine.Evaluate(source, policy, new() { Profile = profile, Delivery = delivery });
        }
        static ComplianceRecommendationResult Advice(CompliancePolicy policy, string profile, ComplianceLicensePreferences? preferences = null) {
            var analysis = ComplianceEngine.AnalyzeAlternatives(Choice, policy, new() { Profile = profile });
            return analysis.GetRecommendation(preferences);
        }
        static SpdxParsedExpression Parse(string source) {
            return SpdxExpressionParser.Parse(source).Expression!;
        }
    }
}
