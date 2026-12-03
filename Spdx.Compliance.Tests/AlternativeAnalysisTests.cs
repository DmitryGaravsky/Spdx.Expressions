using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceRecommendationStatus;
using static Spdx.Compliance.ComplianceRouteAvailability;
using static Spdx.Compliance.ComplianceRouteParticipation;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class AlternativeAnalysisTests {
        const string Settings = """
            {"schemaVersion":2,"id":"choices","allow":["MIT","Apache-2.0","MIT+"],
             "deny":["GPL-3.0-only"],
             "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
             "denyExactPairs":["MIT WITH LLVM-exception"],
             "profiles":{"strict":["GPL-3.0-only"],"mit-banned":["MIT"]},
             "notice":{"license":"OFL-1.1","file":"NOTICE","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
             "preferredLicenses":["mit","Apache-2.0","OFL-1.1","GPL-3.0-only"]}
            """;
        const string Compound = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR ISC)";
        const string NoticeChoice = "OFL-1.1 OR MIT";
        [Test]
        public void RanksAfterPolicyWithoutChangingActionsAndReplaysNestedOriginalCoordinates() {
            const string text = " \r\n(Apache-2.0 OR (mit OR GPL-3.0-only)) \n";
            var policy = Fixtures.Policy(Settings);
            var parsed = Parse(text);
            var analysis = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy);
            var fromText = ComplianceEngine.AnalyzeAlternatives(text, policy);
            var original = ComplianceEngine.Evaluate(text, policy);
            Assert.That(JsonSerializer.Serialize(analysis.Evaluation), Is.EqualTo(JsonSerializer.Serialize(original)));
            Assert.That(JsonSerializer.Serialize(fromText.Evaluation), Is.EqualTo(JsonSerializer.Serialize(original)));
            Assert.That(analysis.Evaluation.Finding.Decision, Is.EqualTo(Conditional));
            Assert.That(analysis.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.ChoiceRequired));
            Assert.That(analysis.Availability, Is.EqualTo(Available));
            Assert.That(analysis.Root!.Finding, Is.SameAs(analysis.Evaluation.Finding));
            Assert.That(analysis.Registry, Is.SameAs(SpdxLicenseRegistry.Default.Identity));
            var ranked = analysis.GetRecommendation();
            Assert.That(ranked.Status, Is.EqualTo(Recommended));
            Assert.That(ranked.Preferences.LicenseIds, Is.EqualTo(new[] { "MIT", "Apache-2.0", "OFL-1.1", "GPL-3.0-only" }));
            var suggestion = ranked.Recommendation!;
            Assert.That(suggestion.Rank, Is.Zero);
            Assert.That(suggestion.LicenseId, Is.EqualTo("MIT"));
            Assert.That(suggestion.Occurrence.Operand, Is.EqualTo("mit"));
            Assert.That(suggestion.Occurrence.Span!.Value.Start, Is.EqualTo(19));
            Assert.That(suggestion.Occurrence.Span!.Value.Length, Is.EqualTo(3));
            Assert.That(suggestion.Route.Selections.SourceText, Is.EqualTo(text));
            Assert.That(suggestion.Route.Selections.Selections, Is.EqualTo(new OrSelection[] { new(4, 35, 1), new(19, 19, 0) }));
            Assert.That(suggestion.Route.Residual.Expression, Is.SameAs(parsed));
            Assert.That(suggestion.Route.Residual.FormatResidual(), Is.EqualTo("((mit))"));
            Assert.That(fromText.GetRecommendation().Recommendation!.Route.Selections.Selections,
                Is.EqualTo(suggestion.Route.Selections.Selections));
            VerifyReplay(parsed, policy, suggestion.Route);
            var sourceOrder = analysis.GetAllowedRoute()!;
            Assert.That(sourceOrder.Selections.Selections, Is.EqualTo(new OrSelection[] { new(4, 35, 0) }));
            Assert.That(sourceOrder.Residual.FormatResidual(), Is.EqualTo("(Apache-2.0)"));
            var overrideIds = new[] { "apache-2.0", "MIT" };
            var preferences = new ComplianceLicensePreferences(overrideIds);
            overrideIds[0] = "ISC";
            var reversed = analysis.GetRecommendation(preferences);
            Assert.That(reversed.Recommendation!.LicenseId, Is.EqualTo("Apache-2.0"));
            Assert.That(reversed.Recommendation.Route.Selections.Selections, Is.EqualTo(sourceOrder.Selections.Selections));
            Assert.That(analysis.GetRecommendation().Recommendation!.LicenseId, Is.EqualTo("MIT"));
            Assert.That(analysis.GetRecommendation(ComplianceLicensePreferences.Empty).Status, Is.EqualTo(Disabled));
            var actions = analysis.Evaluation.GetActionSummary();
            Assert.That(actions.CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(actions.BranchConditions.Single().RequiredChoices, Is.EqualTo(new OrSelection[] { new(4, 35, 1) }));
        }
        [Test]
        public void RetainsAPartialSelectionAndCompletesIndependentChoices() {
            var policy = Fixtures.Policy(Settings);
            var parsed = Parse(Compound);
            var unbound = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy);
            Assert.That(unbound.Evaluation.GetActionSummary().CurrentActions.Length, Is.EqualTo(2));
            Assert.That(unbound.GetRecommendation().Status, Is.EqualTo(NoEligibleLicense));
            var partial = new OrSelectionSet(Compound, [new(1, 19, 0)]);
            var context = new ComplianceContext { OrSelections = partial };
            var analysis = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy, context);
            Assert.That(analysis.Availability, Is.EqualTo(Available));
            Assert.That(analysis.GetRecommendation().Status, Is.EqualTo(SelectionSupplied));
            Assert.That(analysis.Evaluation.GetActionSummary().CurrentActions.Single().Span!.Value.Start, Is.EqualTo(27));
            var firstOr = analysis.Root!.Children[0].Children[0];
            var secondOr = analysis.Root.Children[1].Children[0];
            Assert.That(firstOr.Children.Select(child => child.Participation), Is.EqualTo(new[] { Active, Discarded }));
            Assert.That(secondOr.Children.Select(child => child.Participation), Is.EqualTo(new[] { Contingent, Contingent }));
            Assert.That(secondOr.Children.Select(child => child.Availability), Is.EqualTo(new[] { Available, Unavailable }));
            var route = analysis.GetAllowedRoute()!;
            Assert.That(route.Selections.Selections, Is.EqualTo(new OrSelection[] { new(1, 19, 0), new(27, 17, 0) }));
            Assert.That(route.Residual.FormatResidual(), Is.EqualTo("(MIT) AND (Apache-2.0)"));
            VerifyReplay(parsed, policy, route);
        }
        [Test]
        public void PreservesLegacyOuterChoiceAndDropsInactiveDescendantsFromTheWitness() {
            const string text = "MIT OR (Apache-2.0 OR OFL-1.1)";
            var policy = Fixtures.Policy(Settings);
            var analysis = ComplianceEngine.AnalyzeAlternatives(text, policy, new() { SelectedBranch = "MIT" });
            Assert.That(analysis.HasOpenChoices, Is.False);
            Assert.That(analysis.Root!.Children[1].Children[0].Children[0].Participation, Is.EqualTo(Discarded));
            Assert.That(analysis.Root.Children[1].Availability, Is.EqualTo(Available));
            Assert.That(analysis.GetRecommendation().Status, Is.EqualTo(SelectionSupplied));
            Assert.That(analysis.GetAllowedRoute()!.Selections.Selections, Is.EqualTo(new OrSelection[] { new(0, 30, 0) }));
            var nested = ComplianceEngine.AnalyzeAlternatives(text, policy, new() { SelectedBranch = "(Apache-2.0 OR OFL-1.1)" });
            Assert.That(nested.HasOpenChoices, Is.True);
            Assert.That(nested.GetAllowedRoute()!.Selections.Selections,
                Is.EqualTo(new OrSelection[] { new(0, 30, 1), new(8, 21, 0) }));
        }
        [Test]
        public void TheFirstRepeatedOccurrenceIsOnlyAPreferenceForANewChoice() {
            const string text = "MIT OR MIT";
            var policy = Fixtures.Policy(Settings);
            var parsed = Parse(text);
            var analysis = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy);
            var suggestion = analysis.GetRecommendation().Recommendation!;
            Assert.That(suggestion.Occurrence.Span!.Value.Start, Is.Zero);
            Assert.That(suggestion.Route.Selections.Selections, Is.EqualTo(new OrSelection[] { new(0, 10, 0) }));
            var declaration = new ComplianceExpressionSource("declaration", parsed);
            var conclusion = new ComplianceExpressionSource("conclusion", Parse("MIT"));
            var history = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                trustMode: ConclusionTrustMode.AcceptUniqueSelection);
            Assert.That(history.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.AmbiguousSelection));
            Assert.That(history.EffectiveFinding.Finding.Reason, Is.EqualTo(ComplianceReason.SourceConflict));
            Assert.That(history.ReplayEvaluation, Is.Null);
            var supplied = new OrSelectionSet(text, [new(0, 10, 1)]);
            var historicalChoice = new ConclusionSelection(declaration.Key, supplied);
            var verified = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, selection: historicalChoice);
            Assert.That(verified.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(verified.DeclarationEvaluation.Finding.SelectedIndex, Is.EqualTo(1));
            Assert.That(verified.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
        }
        [Test]
        public void NoticeRoutesBecomeAvailableOnlyWithTheirOriginalDeliveryEvidence() {
            var policy = Fixtures.Policy(Settings);
            var preferences = new ComplianceLicensePreferences(["OFL-1.1", "MIT"]);
            var pending = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy);
            Assert.That(pending.Root!.Children[0].Availability, Is.EqualTo(RequiresEvidence));
            Assert.That(pending.Root.Children[0].Finding.Notice!.File, Is.EqualTo("NOTICE"));
            Assert.That(pending.GetRecommendation(preferences).Recommendation!.LicenseId, Is.EqualTo("MIT"));
            var solelyPending = ComplianceEngine.AnalyzeAlternatives("OFL-1.1 OR GPL-3.0-only", policy);
            Assert.That(solelyPending.Availability, Is.EqualTo(RequiresEvidence));
            Assert.That(solelyPending.GetRecommendation().Status, Is.EqualTo(NoEligibleLicense));
            Assert.That(solelyPending.GetAllowedRoute(), Is.Null);
            var delivery = new NoticeDelivery("artifact", true, [new("NOTICE", new string('a', 64))]);
            var delivered = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy, new() { Delivery = delivery });
            var suggestion = delivered.GetRecommendation(preferences).Recommendation!;
            Assert.That(suggestion.LicenseId, Is.EqualTo("OFL-1.1"));
            Assert.That(suggestion.Route.ReplayEvaluation.Finding.Children[0].Notice!.Delivery, Is.EqualTo("artifact"));
            var wrong = new NoticeDelivery("artifact", true, [new("NOTICE", new string('b', 64))]);
            var mismatched = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy, new() { Delivery = wrong });
            Assert.That(mismatched.Root!.Children[0].Availability, Is.EqualTo(Unavailable));
            Assert.That(mismatched.Root.Children[0].Finding.Reason, Is.EqualTo(ComplianceReason.NoticeMismatch));
            Assert.That(mismatched.GetRecommendation(preferences).Recommendation!.LicenseId, Is.EqualTo("MIT"));
        }
        [TestCase("MIT+ OR ISC", "MIT+")]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0 OR ISC", "GPL-2.0-only WITH Classpath-exception-2.0")]
        [TestCase("MIT AND MIT OR ISC", "MIT AND MIT")]
        public void RetainsExactNonSingleLicenseRoutes(string text, string expected) {
            var policy = Fixtures.Policy(Settings);
            var analysis = ComplianceEngine.AnalyzeAlternatives(text, policy);
            Assert.That(analysis.Availability, Is.EqualTo(Available));
            Assert.That(analysis.GetRecommendation().Status, Is.EqualTo(NoEligibleLicense));
            var route = analysis.GetAllowedRoute()!;
            Assert.That(route.Residual.FormatResidual(), Is.EqualTo(expected));
            VerifyReplay(Parse(text), policy, route);
        }
        [Test]
        public void ReplaysAnApprovedReferenceUsingTheOriginalDocumentScope() {
            string digest = Convert.ToHexStringLower(SHA256.HashData("terms"u8));
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"references","preferredLicenses":["MIT"],
                 "referenceApprovals":[{"document":"A","id":"LicenseRef-X","sha256":"{{digest}}"}]}
                """);
            var definition = new ComplianceReferenceDefinition("A", "X", "terms"u8);
            var evidence = new ComplianceReferenceEvidence(["A"], [definition], []);
            var analysis = ComplianceEngine.AnalyzeAlternatives("LicenseRef-X OR MIT", policy,
                new() { Document = "A", References = evidence });
            Assert.That(analysis.GetRecommendation().Status, Is.EqualTo(NoEligibleLicense));
            var route = analysis.GetAllowedRoute()!;
            Assert.That(route.Residual.FormatResidual(), Is.EqualTo("LicenseRef-X"));
            Assert.That(route.ReplayEvaluation.Finding.Children[0].Reference!.Approved, Is.True);
        }
        [Test]
        public void LocalAvailabilityDoesNotOverrideAGlobalBanOrMandatoryDenial() {
            var policy = Fixtures.Policy(Settings);
            var strict = ComplianceEngine.AnalyzeAlternatives("MIT OR GPL-3.0-only", policy, new() { Profile = "strict" });
            Assert.That(strict.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.ProhibitedPresence));
            Assert.That(strict.Evaluation.Finding.Span!.Value.Start, Is.EqualTo(7));
            Assert.That(strict.Root!.Availability, Is.EqualTo(Available));
            Assert.That(strict.Availability, Is.EqualTo(Unavailable));
            Assert.That(strict.GetRecommendation().Status, Is.EqualTo(Blocked));
            Assert.That(strict.GetAllowedRoute(), Is.Null);
            var mandatory = ComplianceEngine.AnalyzeAlternatives("(MIT OR Apache-2.0) AND GPL-3.0-only", policy);
            Assert.That(mandatory.Root!.Children[0].Availability, Is.EqualTo(Available));
            Assert.That(mandatory.Availability, Is.EqualTo(Unavailable));
            Assert.That(mandatory.GetRecommendation().Status, Is.EqualTo(Blocked));
            var deniedPair = ComplianceEngine.AnalyzeAlternatives("MIT WITH LLVM-exception OR GPL-3.0-only", policy);
            Assert.That(deniedPair.Root!.Children[0].Finding.Reason, Is.EqualTo(ComplianceReason.PairDenied));
            Assert.That(deniedPair.GetAllowedRoute(), Is.Null);
        }
        [Test]
        public void ReportsWhyAdviceIsUnavailable() {
            var policy = Fixtures.Policy(Settings);
            var plain = ComplianceEngine.AnalyzeAlternatives("MIT", policy);
            Assert.That(plain.GetRecommendation().Status, Is.EqualTo(NoOpenChoice));
            Assert.That(plain.GetAllowedRoute()!.Selections.Selections, Is.Empty);
            var unknown = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy, new() { Profile = "missing" });
            Assert.That(unknown.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.ProfileUnconfigured));
            Assert.That(unknown.Root, Is.Null);
            Assert.That(unknown.GetRecommendation().Status, Is.EqualTo(Blocked));
            var noRank = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy);
            Assert.That(noRank.GetRecommendation(new(["OFL-1.1", "GPL-3.0-only"])).Status, Is.EqualTo(NoMatchingRank));
            var missing = ComplianceEngine.AnalyzeAlternatives(null, policy);
            Assert.That(missing.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.FieldMissing));
            Assert.That(missing.GetRecommendation().Status, Is.EqualTo(Blocked));
            var stale = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy, new() { OrSelections = new("other", []) });
            Assert.That(stale.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.SelectionMismatch));
            Assert.That(stale.GetRecommendation().Status, Is.EqualTo(Blocked));
            Assert.That(stale.GetAllowedRoute(), Is.Null);
            var suppliedEmpty = ComplianceEngine.AnalyzeAlternatives(NoticeChoice, policy, new() { OrSelections = new(NoticeChoice, []) });
            Assert.That(suppliedEmpty.GetRecommendation().Status, Is.EqualTo(SelectionSupplied));
            Assert.That(suppliedEmpty.GetAllowedRoute()!.Selections.Selections, Is.EqualTo(new OrSelection[] { new(0, 14, 1) }));
            var shortPolicy = Fixtures.Policy("""{"schemaVersion":2,"id":"short","allow":["MIT"],"maxExpressionCharacters":5}""");
            var incomplete = ComplianceEngine.AnalyzeParsedAlternatives(Parse(NoticeChoice), shortPolicy);
            Assert.That(incomplete.Evaluation.IsComplete, Is.False);
            Assert.That(incomplete.Root, Is.Null);
            Assert.That(incomplete.GetRecommendation().Status, Is.EqualTo(Incomplete));
        }
        [Test]
        public void HandlesLongFlatAndIndependentChoices() {
            var policy = Fixtures.Policy(Settings);
            const int repeatedCount = 8_000;
            string repeated = string.Join(" OR ", Enumerable.Repeat("MIT", repeatedCount));
            var flat = ComplianceEngine.AnalyzeAlternatives(repeated, policy);
            Assert.That(flat.Root!.Children.Length, Is.EqualTo(repeatedCount));
            Assert.That(flat.GetRecommendation().Recommendation!.Route.Selections.Selections,
                Is.EqualTo(new OrSelection[] { new(0, 55_996, 0) }));
            const int independentCount = 1_400;
            string independent = string.Join(" AND ", Enumerable.Repeat("(MIT OR Apache-2.0)", independentCount));
            var compound = ComplianceEngine.AnalyzeAlternatives(independent, policy);
            var route = compound.GetAllowedRoute()!;
            Assert.That(route.Selections.Selections.Length, Is.EqualTo(independentCount));
            Assert.That(route.Selections.Selections[1_399], Is.EqualTo(new OrSelection(33_577, 17, 0)));
            Assert.That(route.ReplayEvaluation.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(compound.GetRecommendation().Status, Is.EqualTo(NoEligibleLicense));
        }
        [Test]
        public void KeepsConcurrentQueriesIndependentAndPropagatesCancellation() {
            var policy = Fixtures.Policy(Settings);
            var parsed = Parse("MIT OR Apache-2.0");
            var shared = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy);
            var preferences = new ComplianceLicensePreferences(["Apache-2.0"]);
            Parallel.For(0, 32, index => {
                if(index % 2 == 0) {
                    var banned = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy, new() { Profile = "mit-banned" });
                    Assert.That(banned.GetRecommendation(preferences).Status, Is.EqualTo(Blocked));
                }
                else {
                    Assert.That(shared.GetRecommendation(preferences).Recommendation!.LicenseId, Is.EqualTo("Apache-2.0"));
                    Assert.That(shared.GetRecommendation().Recommendation!.LicenseId, Is.EqualTo("MIT"));
                }
            });
            using(var cancellation = new CancellationTokenSource()) {
                cancellation.Cancel();
                var token = cancellation.Token;
                Assert.Throws<OperationCanceledException>(() => ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy, cancellationToken: token));
                Assert.Throws<OperationCanceledException>(() => shared.GetRecommendation(cancellationToken: token));
                Assert.Throws<OperationCanceledException>(() => shared.GetAllowedRoute(token));
                Assert.Throws<OperationCanceledException>(() => new ComplianceLicensePreferences([], token));
            }
        }
        static SpdxParsedExpression Parse(string expression) {
            return SpdxExpressionParser.Parse(expression).Expression!;
        }
        static void VerifyReplay(SpdxParsedExpression expression, CompliancePolicy policy, ComplianceAllowedRoute route) {
            var replay = ComplianceEngine.EvaluateParsed(expression, policy, new() { OrSelections = route.Selections });
            Assert.That(replay.IsComplete, Is.True);
            Assert.That(replay.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(replay.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(route.Residual.OpenChoices, Is.Empty);
        }
    }
}
