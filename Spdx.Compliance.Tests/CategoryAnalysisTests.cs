using System;
using System.Linq;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceCategoryRouteScope;
using static Spdx.Compliance.ComplianceRouteAvailability;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class CategoryAnalysisTests {
        const string PolicyJson = """
            {"schemaVersion":2,"id":"categories","allow":["MIT","ISC"],
             "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
             "deny":["GPL-3.0-only","LGPL-2.1-only","CC-BY-NC-4.0"],"preferredLicenses":["MIT"],
             "termCategories":{"MIT":[],"GPL-3.0-only":["strong"],"GPL-2.0-only":["strong"],
              "LGPL-2.1-only":["library"],"CC-BY-NC-4.0":["restricted"],
              "GPL-2.0-only WITH Classpath-exception-2.0":["custom qualifier"]}}
            """;
        static readonly ComplianceCategoryOptions AllowedRoutes = new() { RouteScope = Allowed };
        [Test]
        public void B01OpenChoiceCanHaveAnAvailableRouteAndAnAvoidableConcern() {
            const string text = "MIT OR GPL-3.0-only";
            var alternatives = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson));
            var projection = alternatives.GetCategoryAnalysis();
            Assert.That(alternatives.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.ChoiceRequired));
            Assert.That(alternatives.Availability, Is.EqualTo(Available));
            Assert.That(projection.RouteScope, Is.EqualTo(Structural));
            Assert.That(projection.HasConsideredRoutes, Is.True);
            Assert.That(projection.PossibleCategories, Is.EqualTo(new[] { "strong" }));
            Assert.That(projection.RequiredCategories, Is.Empty);
            Assert.That(projection.HasPossibleUnclassifiedOccurrence, Is.False);
            Assert.That(projection.Occurrences.Select(occurrence => (occurrence.Text, occurrence.Span.Start, occurrence.Span.Length,
                occurrence.IsRequired)), Is.EqualTo(new[] { ("MIT", 0, 3, false), ("GPL-3.0-only", 7, 12, false) }));
            Assert.That(projection.Occurrences[0].IsClassified, Is.True);
            Assert.That(projection.Occurrences[0].Matches.Single().Categories, Is.Empty);
            var allowed = alternatives.GetCategoryAnalysis(AllowedRoutes);
            Assert.That(allowed.HasConsideredRoutes, Is.True);
            Assert.That(allowed.PossibleCategories, Is.Empty);
            Assert.That(allowed.Occurrences.Select(occurrence => (occurrence.IsInScope, occurrence.IsRequired)),
                Is.EqualTo(new[] { (true, true), (false, false) }));
            Assert.That(allowed.Occurrences[1].Matches.Single().Categories, Is.EqualTo(new[] { "strong" }));
            Assert.That(alternatives.GetRecommendation().Status, Is.EqualTo(ComplianceRecommendationStatus.Recommended));
        }
        [Test]
        public void B02ASeparateMandatoryConcernSurvivesLocalAvailability() {
            var alternatives = ComplianceEngine.AnalyzeAlternatives("(MIT OR GPL-3.0-only) AND LGPL-2.1-only", Fixtures.Policy(PolicyJson));
            var projection = alternatives.GetCategoryAnalysis();
            Assert.That(projection.RequiredCategories, Is.EqualTo(new[] { "library" }));
            Assert.That(projection.PossibleCategories, Is.EqualTo(new[] { "library", "strong" }));
            Assert.That(projection.Occurrences.Where(occurrence => occurrence.IsRequired).Select(occurrence => occurrence.Text),
                Is.EqualTo(new[] { "LGPL-2.1-only" }));
            Assert.That(projection.Root!.Children[0].Alternative!.Availability, Is.EqualTo(Available));
            Assert.That(alternatives.Availability, Is.EqualTo(Unavailable));
            Assert.That(alternatives.GetRecommendation().Status, Is.EqualTo(ComplianceRecommendationStatus.Blocked));
            var allowed = alternatives.GetCategoryAnalysis(AllowedRoutes);
            Assert.That(allowed.HasConsideredRoutes, Is.False);
            Assert.That(allowed.RequiredCategories, Is.Empty);
            Assert.That(allowed.PossibleCategories, Is.Empty);
            Assert.That(allowed.Root!.Children[0].HasLocalRoutes, Is.True);
            Assert.That(allowed.Occurrences.All(occurrence => !occurrence.IsInScope), Is.True);
        }
        [TestCase("GPL-3.0-only AND (LGPL-2.1-only OR CC-BY-NC-4.0)", 1)]
        [TestCase("(LGPL-2.1-only OR CC-BY-NC-4.0) AND GPL-3.0-only", 0)]
        public void B03MandatorySiblingAndMixedAlternativesSurviveInEitherOrder(string text, int groupIndex) {
            var result = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson)).GetCategoryAnalysis();
            Assert.That(result.RequiredCategories, Is.EqualTo(new[] { "strong" }));
            Assert.That(result.PossibleCategories, Is.EqualTo(new[] { "library", "restricted", "strong" }));
            var group = result.Root!.Children[groupIndex].Children.Single();
            Assert.That(group.IsMixedChoice, Is.True);
            Assert.That(group.RequiredCategories, Is.Empty);
            Assert.That(group.Children.Select(branch => branch.PossibleCategories.Single()), Is.EqualTo(new[] { "library", "restricted" }));
            Assert.That(result.Occurrences.Single(occurrence => occurrence.IsRequired).Text, Is.EqualTo("GPL-3.0-only"));
        }
        [Test]
        public void B05EqualCategoryRoutesKeepDistinctOccurrencesAndUnknownCoverage() {
            const string text = "(GPL-3.0-only OR GPL-2.0-only) AND (MIT OR (Mystery OR GPL-3.0-only))";
            var projection = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson)).GetCategoryAnalysis();
            Assert.That(projection.RequiredCategories, Is.EqualTo(new[] { "strong" }));
            Assert.That(projection.HasPossibleUnclassifiedOccurrence, Is.True);
            Assert.That(projection.Occurrences, Has.Length.EqualTo(5));
            Assert.That(projection.Occurrences.Select(occurrence => occurrence.Span.Start), Is.EqualTo(new[] { 1, 17, 36, 44, 55 }));
            Assert.That(projection.Occurrences.All(occurrence => !occurrence.IsRequired), Is.True);
            Assert.That(projection.Occurrences[3].CanonicalTerm, Is.Null);
            Assert.That(projection.Occurrences[3].IsClassified, Is.False);
            Assert.That(projection.Root!.Children[0].Children[0].IsMixedChoice, Is.False);
            Assert.That(projection.Root.Children[1].Children[0].Children[1].Children[0].HasPossibleUnclassifiedOccurrence, Is.True);
        }
        [Test]
        public void B05ApprovedPairKeepsBaseAndQualifierAndAnInactiveBranchRemainsInspectable() {
            const string pair = "GPL-2.0-only WITH Classpath-exception-2.0";
            const string text = "(MIT OR " + pair + ") AND ISC";
            var policy = Fixtures.Policy(PolicyJson);
            var projection = ComplianceEngine.AnalyzeAlternatives(text, policy,
                new() { OrSelections = new(text, [new(1, 48, 0)]) }).GetCategoryAnalysis();
            Assert.That(projection.HasConsideredRoutes, Is.True);
            Assert.That(projection.PossibleCategories, Is.Empty);
            Assert.That(projection.RequiredCategories, Is.Empty);
            Assert.That(projection.Occurrences[1].IsInScope, Is.False);
            Assert.That(projection.Occurrences[1].Matches.Select(match => match.Term), Is.EqualTo(new[] { "GPL-2.0-only", pair }));
            var pairNode = projection.Root!.Children[0].Children[0].Children[1];
            Assert.That(pairNode.Alternative!.Finding.Reason, Is.EqualTo(ComplianceReason.PairAllowed));
            Assert.That(pairNode.Alternative.Participation, Is.EqualTo(ComplianceRouteParticipation.Discarded));
            Assert.That(pairNode.PossibleCategories, Is.EqualTo(new[] { "custom qualifier", "strong" }));
            var allowed = ComplianceEngine.AnalyzeAlternatives(pair, policy).GetCategoryAnalysis(AllowedRoutes);
            Assert.That(allowed.RequiredCategories, Is.EqualTo(new[] { "custom qualifier", "strong" }));
            Assert.That(allowed.Alternatives.Evaluation.GetActionSummary().CurrentActions, Is.Empty);
        }
        [Test]
        public void CommonCategoriesCanComeFromDifferentTermsInNestedAlternatives() {
            const string text = "(MPL-2.0 AND LGPL-2.1-only) OR ((GPL-3.0-only AND CC-BY-NC-4.0) OR (MPL-2.0 AND ISC))";
            const string json = """
                {"schemaVersion":2,"id":"arbitrary","termCategories":{"MPL-2.0":["shared"],"GPL-3.0-only":["shared"],
                 "ISC":["optional"],"LGPL-2.1-only":["library"],"CC-BY-NC-4.0":["commercial"]}}
                """;
            var projection = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(json)).GetCategoryAnalysis();
            Assert.That(projection.RequiredCategories, Is.EqualTo(new[] { "shared" }));
            Assert.That(projection.PossibleCategories, Is.EqualTo(new[] { "commercial", "library", "optional", "shared" }));
            Assert.That(projection.Root!.IsMixedChoice, Is.True);
            Assert.That(projection.Root.Children[1].Children[0].IsMixedChoice, Is.True);
            Assert.That(projection.Occurrences.Any(occurrence => occurrence.IsRequired), Is.False);
        }
        [Test]
        public void ComparisonDimensionsAreOrdinalAndAffectOnlyMixedFlags() {
            const string text = "GPL-2.0-only WITH Classpath-exception-2.0 OR GPL-3.0-only";
            var alternatives = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson));
            var baseline = alternatives.GetCategoryAnalysis();
            var hidden = alternatives.GetCategoryAnalysis(new() { IgnoredComparisonCategories = ["custom qualifier"] });
            var differentCase = alternatives.GetCategoryAnalysis(new() { IgnoredComparisonCategories = ["Custom qualifier"] });
            Assert.That(baseline.Root!.IsMixedChoice, Is.True);
            Assert.That(hidden.Root!.IsMixedChoice, Is.False);
            Assert.That(differentCase.Root!.IsMixedChoice, Is.True);
            Assert.That(hidden.PossibleCategories, Is.EqualTo(new[] { "custom qualifier", "strong" }));
            Assert.That(hidden.RequiredCategories, Is.EqualTo(new[] { "strong" }));
            Assert.That(hidden.Occurrences[0].Matches[1].Categories.Single(), Is.EqualTo("custom qualifier"));
        }
        [Test]
        public void OriginalAndEffectiveCategoriesRetainTheirKeysAndUnknownPairsKeepBaseTags() {
            const string json = """
                {"schemaVersion":2,"id":"mapped","termAliases":{"GPL-2.0+":"GPL-2.0-or-later"},
                 "termCategories":{"GPL-2.0+":["original"],"GPL-2.0-or-later":["target"],
                 "GPL-2.0-or-later WITH LLVM-exception":["pair"],"GPL-2.0":["plain"]}}
                """;
            const string text = " \r\nGPL-2.0+ WITH llvm-exception AND GPL-2.0+ WITH Unknown-Exception AND LicenseRef-Custom";
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var projection = ComplianceEngine.AnalyzeParsedAlternatives(parsed, Fixtures.Policy(json)).GetCategoryAnalysis();
            var original = projection.Occurrences[0];
            Assert.That(projection.Root!.Syntax, Is.SameAs(parsed.Root));
            Assert.That(original.Text, Is.EqualTo("GPL-2.0+ WITH llvm-exception"));
            Assert.That(original.CanonicalTerm, Is.EqualTo("GPL-2.0+ WITH LLVM-exception"));
            Assert.That(original.EffectiveTerm, Is.EqualTo("GPL-2.0-or-later WITH LLVM-exception"));
            Assert.That(original.IsClassified, Is.True);
            Assert.That(original.Matches.Select(match => match.Term),
                Is.EqualTo(new[] { "GPL-2.0+", "GPL-2.0-or-later", "GPL-2.0-or-later WITH LLVM-exception" }));
            Assert.That(projection.Occurrences[1].IsClassified, Is.False);
            Assert.That(projection.Occurrences[1].Matches.Select(match => match.Term), Is.EqualTo(new[] { "GPL-2.0+", "GPL-2.0-or-later" }));
            Assert.That(projection.Occurrences[2].IsClassified, Is.False);
            Assert.That(projection.RequiredCategories, Is.EqualTo(new[] { "original", "pair", "target" }));
        }
        [TestCase("LLVM-exception", false)]
        [TestCase("Classpath-exception-2.0", false)]
        [TestCase("LLVM-exception", true)]
        [TestCase("Classpath-exception-2.0", true)]
        public void PairAliasCollisionRetainsSourceCategoriesUnderReviewOrExactDenial(string exception, bool deny) {
            const string original = "GPL-2.0-with-classpath-exception";
            const string target = "GPL-2.0-only WITH Classpath-exception-2.0";
            string pair = original + " WITH " + exception;
            string text = "MIT OR " + pair;
            string denial = deny ? $""","denyExactPairs":["{pair}"]""" : "";
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"pair-collision","allow":["MIT"],"preferredLicenses":["MIT"],
                 "allowExactPairs":["{{target}}"]{{denial}},"termAliases":{"{{original}}":"{{target}}"},
                 "termCategories":{"{{original}}":["source"],"{{pair}}":[],
                  "GPL-2.0-only":["mapped-left"],"{{target}}":["mapped-pair"]}
                }
                """);
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var fromText = ComplianceEngine.AnalyzeAlternatives(text, policy);
            var fromParsed = ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy);
            foreach(var alternatives in new[] { fromText, fromParsed }) {
                var finding = alternatives.Root!.Children[1].Finding;
                var decision = deny ? ComplianceDecision.Deny : ComplianceDecision.Review;
                var reason = deny ? ComplianceReason.PairDenied : ComplianceReason.AliasExceptionConflict;
                var alias = new ComplianceTermAlias(pair, original, target, null, true);
                Assert.That((finding.Decision, finding.Reason, finding.TermAlias), Is.EqualTo((decision, reason, alias)));
                Assert.That((finding.LicenseSpan?.Start, finding.ExceptionSpan?.Start), Is.EqualTo((7, 45)));
                Assert.That(alternatives.GetRecommendation().Recommendation?.LicenseId, Is.EqualTo("MIT"));
                foreach(var scope in new[] { Structural, Allowed }) {
                    var categories = alternatives.GetCategoryAnalysis(new() { RouteScope = scope });
                    var occurrence = categories.Occurrences[1];
                    Assert.That((occurrence.Text, occurrence.Span.Start, occurrence.Span.Length), Is.EqualTo((pair, 7, pair.Length)));
                    Assert.That(occurrence.CanonicalTerm, Is.EqualTo(pair));
                    Assert.That(occurrence.EffectiveTerm, Is.Null);
                    Assert.That(occurrence.TermAlias, Is.EqualTo(alias));
                    Assert.That(occurrence.Matches.Select(match => match.Term), Is.EqualTo(new[] { original, pair }));
                    Assert.That(occurrence.Matches[1].Categories, Is.Empty);
                    Assert.That(occurrence.IsClassified, Is.True);
                    Assert.That(occurrence.IsInScope, Is.EqualTo(scope == Structural));
                    string[] possible = scope == Structural ? ["source"] : [];
                    Assert.That(categories.PossibleCategories, Is.EqualTo(possible));
                }
            }
        }
        [Test]
        public void RepeatedPairsKeepExactEmptyAndLeftOnlyRulesDistinctWithoutDuplicatingHits() {
            const string text = "mit WITH llvm-exception AND MIT WITH LLVM-exception AND MIT WITH AdditionRef-custom AND MIT+ WITH LLVM-exception";
            const string policyJson = """
                {"schemaVersion":2,"id":"pair-categories","termCategories":{
                  "MIT":["z-left","a-left"],"MIT WITH LLVM-exception":[]}}
                """;
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var alternatives = ComplianceEngine.AnalyzeParsedAlternatives(parsed, Fixtures.Policy(policyJson));
            var structural = alternatives.GetCategoryAnalysis();
            var allowed = alternatives.GetCategoryAnalysis(AllowedRoutes);
            foreach(var categories in new[] { structural, allowed }) {
                var atoms = categories.Occurrences;
                Assert.That(atoms.Select(atom => atom.Span.Start), Is.EqualTo(new[] { 0, 28, 56, 88 }));
                Assert.That(atoms.Select(atom => (atom.Text, atom.EffectiveTerm)), Is.EqualTo(new[] {
                    ("mit WITH llvm-exception", "MIT WITH LLVM-exception"),
                    ("MIT WITH LLVM-exception", "MIT WITH LLVM-exception"),
                    ("MIT WITH AdditionRef-custom", "MIT WITH AdditionRef-custom"),
                    ("MIT+ WITH LLVM-exception", "MIT+ WITH LLVM-exception")
                }));
                Assert.That(atoms.Select(atom => atom.IsClassified), Is.EqualTo(new[] { true, true, false, false }));
                Assert.That(atoms.Select(atom => string.Join("/", atom.Matches.Select(match => match.Term))),
                    Is.EqualTo(new[] { "MIT/MIT WITH LLVM-exception", "MIT/MIT WITH LLVM-exception", "MIT", "" }));
                Assert.That(atoms[0].Matches[0].Categories, Is.EqualTo(new[] { "z-left", "a-left" }));
                Assert.That(atoms[0].Matches[1].Categories, Is.Empty);
            }
            Assert.That(structural.RequiredCategories, Is.EqualTo(new[] { "a-left", "z-left" }));
            Assert.That(allowed.HasConsideredRoutes, Is.False);
            Assert.That(allowed.PossibleCategories, Is.Empty);
        }
        [Test]
        public void ReferenceUnderWithRemainsExplanatoryAndUnknownLicenseStaysUnclassified() {
            const string text = "LicenseRef-custom WITH LLVM-exception AND Unknown-License WITH LLVM-exception";
            var alternatives = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson));
            var categories = alternatives.GetCategoryAnalysis();
            Assert.That(categories.Occurrences.Select(atom => atom.Text),
                Is.EqualTo(new[] { "LicenseRef-custom WITH LLVM-exception", "Unknown-License WITH LLVM-exception" }));
            Assert.That(categories.Occurrences.All(atom => atom.CanonicalTerm is null && atom.EffectiveTerm is null && atom.Matches.IsEmpty),
                Is.True);
            var referencePair = categories.Root!.Children[0];
            Assert.That(referencePair.Children, Is.Empty);
            Assert.That(referencePair.Alternative!.Finding.Children.Single().Reason, Is.EqualTo(ComplianceReason.ReferenceUnresolved));
            Assert.That(referencePair.Alternative.Finding.Reason, Is.EqualTo(ComplianceReason.PairUnlisted));
        }
        [Test]
        public void AllowedScopeObservesGlobalPresenceAndNoticeEvidence() {
            const string json = """
                {"schemaVersion":2,"id":"presence","allow":["MIT"],"profiles":{"strict":["GPL-3.0-only"]},
                 "termCategories":{"MIT":["permitted"],"GPL-3.0-only":["banned"]}}
                """;
            var alternatives = ComplianceEngine.AnalyzeAlternatives("MIT OR GPL-3.0-only", Fixtures.Policy(json), new() { Profile = "strict" });
            Assert.That(alternatives.Availability, Is.EqualTo(Unavailable));
            var structural = alternatives.GetCategoryAnalysis();
            Assert.That(structural.PossibleCategories, Is.EqualTo(new[] { "banned", "permitted" }));
            var allowed = alternatives.GetCategoryAnalysis(AllowedRoutes);
            Assert.That(allowed.HasConsideredRoutes, Is.False);
            Assert.That(allowed.Root!.HasLocalRoutes, Is.True);
            Assert.That(allowed.PossibleCategories, Is.Empty);
            var notice = ComplianceEngine.AnalyzeAlternatives("OFL-1.1", Fixtures.Policy());
            Assert.That(notice.Availability, Is.EqualTo(RequiresEvidence));
            Assert.That(notice.GetCategoryAnalysis(AllowedRoutes).HasConsideredRoutes, Is.False);
        }
        [TestCase(""" "termCategories":null """)]
        [TestCase(""" "termCategories":[] """)]
        [TestCase(""" "termCategories":{"MIT":null} """)]
        [TestCase(""" "termCategories":{"MIT":"value"} """)]
        [TestCase(""" "termCategories":{"MIT":[null]} """)]
        [TestCase(""" "termCategories":{"MIT":[" "]} """)]
        [TestCase(""" "termCategories":{"MIT":["same","same"]} """)]
        [TestCase(""" "termCategories":{"MIT":["a"],"mit":["b"]} """)]
        [TestCase(""" "termCategories":{"MIT WITH LLVM-exception":["a"],"mit  WITH llvm-exception":["b"]} """)]
        [TestCase(""" "termCategories":{"MIT OR ISC":[]} """)]
        [TestCase(""" "termCategories":{"LicenseRef-Example":[]} """)]
        [TestCase(""" "termCategories":{"MIT WITH Unknown-Exception":[]} """)]
        public void RequiresExactKnownKeysAndUniqueCategoryIDs(string properties) {
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy($$"""{"schemaVersion":2,"id":"category",{{properties}}}"""));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [Test]
        public void CategoryMembershipCeilingIncludesExplicitEmptyAndKeepsOrdinalValues() {
            const string json = """
                {"schemaVersion":2,"id":"category","termCategories":{"MIT":["A","a"],"ISC":[]}}
                """;
            var policy = Fixtures.Policy(json, limits: new() { MaxCategoryMemberships = 3 });
            var result = ComplianceEngine.AnalyzeAlternatives("MIT AND ISC", policy).GetCategoryAnalysis();
            Assert.That(result.RequiredCategories, Is.EqualTo(new[] { "A", "a" }));
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(json, limits: new() { MaxCategoryMemberships = 2 }));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InputLimit));
        }
        [Test]
        public void RetainsAdmittedOccurrencesWhenSelectionFailsAndObservesCancellation() {
            var policy = Fixtures.Policy(PolicyJson);
            var alternatives = ComplianceEngine.AnalyzeAlternatives("MIT OR ISC", policy, new() { SelectedBranch = "missing" });
            var projection = alternatives.GetCategoryAnalysis();
            Assert.That(projection.HasConsideredRoutes, Is.False);
            Assert.That(projection.Occurrences.Select(occurrence => occurrence.Text), Is.EqualTo(new[] { "MIT", "ISC" }));
            Assert.That(projection.PossibleCategories, Is.Empty);
            Assert.Throws<OperationCanceledException>(() => alternatives.GetCategoryAnalysis(cancellationToken: new(true)));
            Assert.Throws<ArgumentException>(() => alternatives.GetCategoryAnalysis(new() { IgnoredComparisonCategories = ["x", "x"] }));
            Assert.Throws<ArgumentOutOfRangeException>(() => alternatives.GetCategoryAnalysis(new() { RouteScope = (ComplianceCategoryRouteScope)99 }));
        }
        [Test]
        public void UnconfiguredProfileDoesNotDiscardCategoriesAndStillAppliesAdmissionLimits() {
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"category","maxExpressionCharacters":3,"termCategories":{"MIT":["tag"]}}""");
            var context = new ComplianceContext { Profile = "unconfigured" };
            var admitted = ComplianceEngine.AnalyzeAlternatives("MIT", policy, context).GetCategoryAnalysis();
            Assert.That(admitted.HasConsideredRoutes, Is.True);
            Assert.That(admitted.RequiredCategories, Is.EqualTo(new[] { "tag" }));
            var exceeded = ComplianceEngine.AnalyzeAlternatives("MIT ", policy, context).GetCategoryAnalysis();
            Assert.That(exceeded.IsComplete, Is.False);
            Assert.That(exceeded.Root, Is.Null);
            var parse = SpdxExpressionParser.Parse("MIT ").Expression!;
            var parsed = ComplianceEngine.AnalyzeParsedAlternatives(parse, policy, context).GetCategoryAnalysis();
            Assert.That(parsed.IsComplete, Is.False);
            Assert.That(parsed.Occurrences, Is.Empty);
        }
        [TestCase(true)]
        [TestCase(false)]
        public void StructuralProjectionCanBindAChoiceWithoutAPolicyProfile(bool legacyChoice) {
            const string text = " (MIT OR GPL-3.0-only) ";
            var context = legacyChoice ? new ComplianceContext { Profile = "absent", SelectedBranch = "GPL-3.0-only" } :
                new ComplianceContext { Profile = "absent", OrSelections = new(text, [new(2, 19, 1)]) };
            var alternative = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson), context);
            Assert.That(alternative.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.ProfileUnconfigured));
            var structural = alternative.GetCategoryAnalysis();
            Assert.That(structural.Root!.Children[0].SelectedIndex, Is.EqualTo(1));
            Assert.That(structural.RequiredCategories, Is.EqualTo(new[] { "strong" }));
            Assert.That(structural.Occurrences.Select(occurrence => (occurrence.IsInScope, occurrence.IsRequired)),
                Is.EqualTo(new[] { (false, false), (true, true) }));
            Assert.That(alternative.GetCategoryAnalysis(AllowedRoutes).HasConsideredRoutes, Is.False);
        }
        [Test]
        public void ManyIndependentChoicesProjectWithoutEnumeratingRoutes() {
            string text = string.Join(" AND ", Enumerable.Repeat("(MIT OR ISC)", 80));
            var projection = ComplianceEngine.AnalyzeAlternatives(text, Fixtures.Policy(PolicyJson)).GetCategoryAnalysis(AllowedRoutes);
            Assert.That(projection.HasConsideredRoutes, Is.True);
            Assert.That(projection.Root!.Children, Has.Length.EqualTo(80));
            Assert.That(projection.Occurrences, Has.Length.EqualTo(160));
            Assert.That(projection.Occurrences.All(occurrence => occurrence.IsInScope && !occurrence.IsRequired), Is.True);
            Assert.That(projection.RequiredCategories, Is.Empty);
            Assert.That(projection.HasPossibleUnclassifiedOccurrence, Is.True);
        }
    }
}
