using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceReason;
using static Spdx.Compliance.ComplianceReviewDisposition;
using static Spdx.Compliance.ComplianceReviewRuleRoles;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ReviewConcernTests {
        const string G = "GPL-3.0-only";
        const string H = "GPL-2.0-only";
        const string L = "LGPL-2.1-only";
        const string F = "MPL-2.0";
        const string C = "CC-BY-NC-4.0";
        const string P = H + " WITH Classpath-exception-2.0";
        const string D = "GPL-2.0-with-classpath-exception";
        const string U = "LicenseRef-vendor-custom";
        const string Settings = """
            {"schemaVersion":2,"id":"review-examples","allow":["MIT","ISC","Apache-2.0"],
             "preferredLicenses":["MIT","ISC","Apache-2.0"],
             "termAliases":{"GPL-2.0":"GPL-2.0-only","GPL-2.0+":"GPL-2.0-or-later",
               "GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
             "termCategories":{"GPL-2.0-only":["strong"],"GPL-2.0-or-later":["strong"],"GPL-3.0-only":["strong"],
               "LGPL-2.1-only":["library"],"MPL-2.0":["file"],"CC-BY-NC-4.0":["restricted"]}}
            """;
        static readonly CompliancePolicy Policy = Fixtures.Policy(Settings);
        // Brackets list ordered terms, and parentheses list their original UTF-16 ranges as start+length.
        [TestCase("R01", "MIT", true, null, "")]
        [TestCase("R02", "Apache-2.0 OR mit", true, "MIT", "")]
        [TestCase("R03", "MIT OR MIT", true, "MIT", "")]
        [TestCase("R04", "MIT AND Apache-2.0", true, null, "")]
        [TestCase("R05", "(MIT OR ISC) AND Apache-2.0", true, null, "")]
        [TestCase("R06", "(MIT AND G) OR Apache-2.0", true, "Apache-2.0", "")]
        [TestCase("R07", "MIT OR G", true, "MIT", "")]
        [TestCase("R08", "(MIT OR G) AND L", false, null, "cat:library[L(26+13)]")]
        [TestCase("R09", "G OR U", false, null, "cat:strong[G(0+12)]")]
        [TestCase("R10", "G OR H", false, null, "cat:strong[H(16+12),G(0+12)]")]
        [TestCase("R11", "G OR L", false, null, "mix[G(0+12),L(16+13)]")]
        [TestCase("R12", "G AND C", false, null, "cat:restricted[C(17+12)]|cat:strong[G(0+12)]")]
        [TestCase("R13", "F AND (G OR L)", false, null, "mix[G(13+12),L(29+13)]|cat:file[F(0+7)]")]
        [TestCase("R14", "(G OR L) OR (G AND L)", false, null, "mix[G(1+12,36+12),L(17+13,53+13)]")]
        [TestCase("R15", "F AND ((G OR L) OR (G AND L))", false, null, "mix[G(14+12,49+12),L(30+13,66+13)]|cat:file[F(0+7)]")]
        [TestCase("R16", "G AND (G OR L)", false, null, "mix[G(18+12),L(34+13)]|cat:strong[G(0+12)]")]
        [TestCase("R17", "G AND G", false, null, "cat:strong[G(0+12,17+12)]")]
        [TestCase("R18", "P OR G", false, null, "pair[P(0+41)]|cat:strong[G(45+12)]")]
        [TestCase("R19", "P OR L", false, null, "mix[P(0+41),L(45+13)]")]
        [TestCase("R20", "P AND H", false, null, "pair[P(0+41)]|cat:strong[H(46+12)]")]
        [TestCase("R21", "D", false, null, "pair[P(0+32)]")]
        [TestCase("R22", "GPL-2.0+ OR GPL-2.0", false, null, "cat:strong[H(12+7),GPL-2.0-or-later(0+8)]")]
        [TestCase("R23", "MIT WITH Unknown-exception", false, null, "")]
        [TestCase("R24", "U OR Unknown-License", false, null, "")]
        [TestCase("R25", "MIT OR U", true, "MIT", "")]
        [TestCase("R26", "gpl-2.0-only WITH classpath-exception-2.0", false, null, "pair[P(0+41)]")]
        [TestCase("R27", "D WITH LLVM-exception", false, null, "pair[D WITH LLVM-exception(0+52)]")]
        [TestCase("R28", "((MIT OR G) AND L) OR L", false, null, "cat:library[L(27+13,45+13)]")]
        [TestCase("R29", "G OR U OR L", false, null, "mix[G(0+12),L(44+13)]")]
        [TestCase("R30", "(G OR L) AND (H OR C)", false, null, "mix[C(53+12),H(37+12),G(1+12),L(17+13)]")]
        public void PortableMatrix(string id, string input, bool available, string? preferred, string expectedGroups) {
            var text = Expand(input);
            var expectedOccurrences = Regex.Matches(text, @"[^()\s]+(?: WITH [^()\s]+)?")
                .Where(match => match.Value is not ("AND" or "OR")).Select(match => (match.Index, match.Length, match.Value)).ToArray();
            foreach(var analysis in Both(text, Policy)) {
                Assert.That(analysis.HasOpenChoices, Is.EqualTo(input.Contains(" OR ", StringComparison.Ordinal)), id);
                Assert.That(analysis.Availability == ComplianceRouteAvailability.Available, Is.EqualTo(available), id);
                var recommendation = analysis.GetRecommendation().Recommendation;
                Assert.That(recommendation?.LicenseId, Is.EqualTo(preferred), id);
                if(recommendation is not null) {
                    var route = recommendation.Route;
                    Assert.That(route.ReplayEvaluation.Finding.Decision, Is.EqualTo(ComplianceDecision.Allow), id);
                    Assert.That(route.Selections.SourceText, Is.EqualTo(text), id);
                    if(id == "R03")
                        Assert.That(recommendation.Occurrence.Span!.Value.Start, Is.Zero);
                }
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete), id);
                Assert.That(review.Issues, Is.Empty, id);
                Assert.That(review.Alternatives, Is.SameAs(analysis));
                Assert.That(DescribeGroupsWithRanges(review), Is.EqualTo(Expand(expectedGroups)), id);
                Assert.That(review.Occurrences.Select(item => (item.Span.Start, item.Span.Length, item.Text)), Is.EqualTo(expectedOccurrences), id);
                foreach(var term in review.Groups.SelectMany(group => group.Terms)) {
                    foreach(var item in term.Occurrences) {
                        Assert.That(review.Occurrences.Single(other => other.Span.Equals(item.Span)), Is.SameAs(item), id);
                        Assert.That(item.Disposition, Is.EqualTo(Contributing), id);
                        Assert.That(item.Finding, Is.SameAs(item.Alternative.Finding), id);
                    }
                }
            }
        }
        [Test]
        public void ReversedBranchesKeepOrdinalGroupsAndUseOnlyTheirOwnSourceCoordinates() {
            const string original = "GPL-3.0-only AND (GPL-3.0-only OR LGPL-2.1-only)";
            const string reordered = "  (lgpl-2.1-only\tOR  gpl-3.0-only) AND (gpl-3.0-only)  ";
            var selection = new OrSelectionSet(original, [new(18, 29, 0)]);
            foreach(var analysis in Both(original, Policy, new() { OrSelections = selection })) {
                var bound = analysis.GetReviewConcerns();
                var term = bound.Groups.Single().Terms.Single();
                Assert.That(term.Occurrences.Select(item => item.Span.Start), Is.EqualTo(new[] { 0, 18 }));
            }
            foreach(var analysis in Both(reordered, Policy)) {
                var review = analysis.GetReviewConcerns();
                Assert.That(Describe(review), Is.EqualTo(Expand("mix[G,L]|cat:strong[G]")));
                Assert.That(review.Occurrences.Select(item => (item.Text, item.Span.Start, item.Span.Length)), Is.EqualTo(new[] {
                    ("lgpl-2.1-only", 3, 13), ("gpl-3.0-only", 21, 12), ("gpl-3.0-only", 40, 12)
                }));
                Assert.That(review.Groups[0].Terms.Select(term => term.Occurrences.Single().Span.Start), Is.EqualTo(new[] { 21, 3 }));
                Assert.That(review.Groups[1].Terms.Single().Occurrences.Single().Span.Start, Is.EqualTo(40));
            }
            foreach(var analysis in Both(reordered, Policy, new() { OrSelections = selection })) {
                var unavailable = analysis.GetReviewConcerns();
                Assert.That(unavailable.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                Assert.That(unavailable.Issues.Single().Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(unavailable.Groups, Is.Empty);
            }
        }
        [Test]
        public void NestedChoicesRetainBranchCoordinatesAndIndependentOrigins() {
            var review = Inspect("F AND (((G OR L) AND C) OR H) AND (G OR C)");
            Assert.That(Describe(review), Is.EqualTo(Expand("mix[C,H,G,L]|cat:file[F]")));
            var (outer, inner, independent) = (review.Choices[0], review.Choices[1], review.Choices[2]);
            Assert.That(outer.HasDirectDifference && outer.HasInheritedMixing, Is.True);
            Assert.That(inner.HasDirectDifference && !inner.HasInheritedMixing, Is.True);
            Assert.That(inner.EnclosingBranch!.Choice, Is.SameAs(outer));
            Assert.That(inner.EnclosingBranch.OperandIndex, Is.Zero);
            Assert.That(outer.ContributingOperandIndexes, Is.EqualTo(new[] { 0, 1 }));
            Assert.That(independent.EnclosingBranch, Is.Null);
            var first = review.Occurrences[1];
            Assert.That(first.EnclosingBranch!.Choice, Is.SameAs(inner));
            Assert.That(first.EnclosingBranch.OperandIndex, Is.Zero);
            Assert.That(first.EnclosingBranch.Span, Is.EqualTo(first.Span));
            Assert.That(first.GoverningMixedChoice, Is.SameAs(outer));
            Assert.That(review.Occurrences[3].GoverningMixedChoice, Is.SameAs(outer));
            Assert.That(review.Occurrences[0].GoverningMixedChoice, Is.Null);
            var repeated = review.Groups[0].Terms.Single(term => term.DisplayTerm == G).Occurrences;
            Assert.That(repeated, Is.EqualTo(new[] { first, review.Occurrences[5] }));
            Assert.That(repeated[1].GoverningMixedChoice, Is.SameAs(independent));
            Assert.That(repeated[1].EnclosingBranch!.OperandIndex, Is.Zero);
        }
        [Test]
        public void DirectAndInheritedMixingAreIndependentOfStructuralMasks() {
            var inherited = Inspect("(G OR L) OR (G AND L)");
            Assert.That(inherited.Choices[0].HasDirectDifference, Is.False);
            Assert.That(inherited.Choices[0].HasInheritedMixing, Is.True);
            Assert.That(inherited.Choices[1].HasDirectDifference, Is.True);
            Assert.That(inherited.Choices[1].HasInheritedMixing, Is.False);
            Assert.That(inherited.Occurrences.All(item => ReferenceEquals(item.GoverningMixedChoice, inherited.Choices[0])), Is.True);
            Assert.That(inherited.Alternatives.GetCategoryAnalysis().Root!.IsMixedChoice, Is.False);
            var pruned = Inspect("((MIT OR G) AND L) OR L");
            Assert.That(pruned.Alternatives.GetCategoryAnalysis().Root!.IsMixedChoice, Is.True);
            Assert.That(pruned.Choices[0].IsMixed, Is.False);
            Assert.That(pruned.Choices[0].ContributingOperandIndexes, Is.EqualTo(new[] { 0, 1 }));
            Assert.That(pruned.Choices[1].ComparisonPerformed, Is.False);
            Assert.That(pruned.Choices[1].ContributingOperandIndexes, Is.Empty);
            Assert.That(pruned.Occurrences[1].AvailableAncestor!.Finding.Kind, Is.EqualTo(SpdxExpressionKind.Group));
            Assert.That(pruned.Groups.Single().Terms.Single().Occurrences.Select(item => item.Span.Start), Is.EqualTo(new[] { 27, 45 }));
            var separate = Inspect("G AND (G OR L)");
            Assert.That(separate.Groups[0].Terms[0].Occurrences.Single().Span.Start, Is.EqualTo(18));
            Assert.That(separate.Groups[0].Terms[1].Occurrences.Single().Span.Start, Is.EqualTo(34));
            Assert.That(separate.Groups[1].Terms.Single().Occurrences.Single().Span.Start, Is.Zero);
            var repeated = Inspect("G AND G");
            Assert.That(repeated.Groups.Single().Terms.Single().Occurrences.Select(item => item.Span.Start), Is.EqualTo(new[] { 0, 17 }));
        }
        [TestCase(true, true, "mix[P,L]|pair[P]|cat:strong[G]")]
        [TestCase(true, false, "mix[P,L]|cat:Exception[P]|cat:MixedAlternatives[P]|cat:strong[P,G]")]
        [TestCase(false, true, "pair[P]|cat:library[L]|cat:strong[G]")]
        [TestCase(false, false, "cat:Exception[P]|cat:MixedAlternatives[P]|cat:library[L]|cat:strong[P,G]")]
        public void GroupingSwitchesFallThroughIndependently(bool mixed, bool pairs, string expected) {
            var policy = WithCategories($$"""
                {"{{H}}":["strong"],"{{G}}":["strong"],"{{L}}":["library"],"{{P}}":["MixedAlternatives","Exception"]}
                """);
            var review = Inspect("(P OR L) AND P AND G", policy, new() { GroupMixedAlternatives = mixed, GroupExceptionPairs = pairs });
            Assert.That(Describe(review), Is.EqualTo(Expand(expected)));
            Assert.That(review.Occurrences[0].GoverningMixedChoice, Is.SameAs(review.Choices.Single()));
            Assert.That(review.Occurrences[1].GoverningMixedChoice, Is.SameAs(review.Choices.Single()));
            Assert.That(review.Occurrences[2].GoverningMixedChoice, Is.Null);
            Assert.That(review.Occurrences[0].Categories, Is.EqualTo(new[] { "Exception", "MixedAlternatives", "strong" }));
            Assert.That(review.Options.GroupMixedAlternatives, Is.EqualTo(mixed));
            Assert.That(review.Options.GroupExceptionPairs, Is.EqualTo(pairs));
        }
        [Test]
        public void ExclusionsChangeComparisonOnlyAndIgnoreCaseVariantsOnlyWhenSpecified() {
            var policy = WithCategories($$"""{"{{G}}":["strong"],"{{H}}":["common","strong"],"{{L}}":["library"]}""");
            var source = "G OR H OR L";
            var mixed = Inspect(source, policy, new() { IgnoredComparisonCategories = ["strong"] });
            Assert.That(Describe(mixed), Is.EqualTo(Expand("mix[H,G,L]")));
            Assert.That(mixed.Choices.Single().ContributingOperandIndexes, Is.EqualTo(new[] { 0, 1, 2 }));
            var equal = Inspect(source, policy, new() { IgnoredComparisonCategories = ["common", "library"] });
            Assert.That(Describe(equal), Is.EqualTo(Expand("cat:common[H]|cat:library[L]|cat:strong[H,G]")));
            Assert.That(equal.Choices.Single().HasDirectDifference, Is.False);
            var upperCase = Inspect(source, policy, new() { IgnoredComparisonCategories = ["Common", "library"] });
            Assert.That(upperCase.Choices.Single().HasDirectDifference, Is.True);
            var emptySets = Inspect(source, policy, new() { IgnoredComparisonCategories = ["common", "library", "strong"] });
            Assert.That(emptySets.Choices.Single().ComparisonPerformed, Is.True);
            Assert.That(emptySets.Choices.Single().IsMixed, Is.False);
            Assert.That(Describe(emptySets), Is.EqualTo(Describe(equal)));
        }
        [Test]
        public void ExactEmptyRulesAndCarriedExceptionsKeepEveryRoleAndSourceSpelling() {
            const string text = " \t(gpl-2.0 WITH llvm-exception) AND (" + D + " OR " + P + ")";
            const string sourcePair = "GPL-2.0 WITH LLVM-exception";
            const string targetPair = H + " WITH LLVM-exception";
            var policy = WithCategories($$"""
                {"GPL-2.0":["strong","source"],"{{H}}":["strong","effective"],"{{sourcePair}}":[],"{{targetPair}}":["carried"],"{{P}}":[]}
                """);
            var result = ComplianceEngine.AnalyzeAlternatives(text, policy).GetReviewConcerns();
            var pair = result.Occurrences[0];
            Assert.That(pair.Text, Is.EqualTo("gpl-2.0 WITH llvm-exception"));
            Assert.That((pair.Span.Start, pair.Span.Length), Is.EqualTo((3, 27)));
            Assert.That(pair.SourceTerm.Text, Is.EqualTo(sourcePair));
            Assert.That(pair.SourceTerm.ExceptionIdentifier, Is.EqualTo("LLVM-exception"));
            Assert.That(pair.EffectiveTerm!.Text, Is.EqualTo(targetPair));
            Assert.That(pair.AliasTarget!.ExceptionIdentifier, Is.Null);
            Assert.That(pair.TermAlias, Is.SameAs(pair.Finding.TermAlias));
            Assert.That(pair.Rewrite, Is.EqualTo(ComplianceReviewRewrite.Applied));
            Assert.That(pair.Matches.Select(hit => (hit.Rule.Term, hit.Roles)), Is.EqualTo(new[] {
                ("GPL-2.0", SourceLeft), (sourcePair, SourceExact), (H, EffectiveLeft), (targetPair, EffectiveExact)
            }));
            Assert.That(pair.Matches[1].Rule.Categories, Is.Empty);
            Assert.That(pair.Categories, Is.EqualTo(new[] { "carried", "effective", "source", "strong" }));
            var introduced = result.Occurrences[1];
            Assert.That(introduced.Text, Is.EqualTo(D));
            Assert.That(introduced.SourceTerm.ExceptionIdentifier, Is.Null);
            Assert.That(introduced.EffectiveTerm!.Text, Is.EqualTo(P));
            Assert.That(introduced.Matches.Select(hit => hit.Roles), Is.EqualTo(new[] { EffectiveLeft, EffectiveExact }));
            var unchanged = result.Occurrences[2];
            Assert.That(unchanged.Matches.Select(hit => hit.Roles), Is.EqualTo(new[] { SourceLeft | EffectiveLeft, SourceExact | EffectiveExact }));
            Assert.That(unchanged.Matches[1].Rule.Categories, Is.Empty);
            Assert.That(result.Groups.Single().Terms.Single(term => term.DisplayTerm == P).Occurrences, Is.EqualTo(new[] { introduced, unchanged }));
            var baseOnly = Inspect("P").Occurrences.Single();
            Assert.That(baseOnly.Matches.Single().Roles, Is.EqualTo(SourceLeft | EffectiveLeft));
            Assert.That(baseOnly.Categories, Is.EqualTo(new[] { "strong" }));
            var empty = Inspect("P", WithCategories($$"""{"{{H}}":[],"{{P}}":[]}"""));
            Assert.That(empty.Groups, Is.Empty);
            Assert.That(empty.Occurrences.Single().Matches, Has.Length.EqualTo(2));
            Assert.That(empty.Occurrences.Single().Disposition, Is.EqualTo(Untagged));
        }
        [TestCase("LLVM-exception")]
        [TestCase("Classpath-exception-2.0")]
        public void RewriteConflictSurvivesPairDenialPresenceAndCoverage(string exception) {
            var source = D + " WITH " + exception;
            var policy = WithCategories($$"""{"{{source}}":["source"],"{{D}}":[],"{{H}}":["strong"],"{{P}}":["target"]}""",
                $"\"denyExactPairs\":[\"{source}\"],\"globalProhibitions\":[\"{P}\"],");
            foreach(var analysis in Both("MIT OR " + source, policy)) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(analysis.Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                Assert.That(analysis.Availability, Is.EqualTo(ComplianceRouteAvailability.Unavailable));
                Assert.That(analysis.Root!.Availability, Is.EqualTo(ComplianceRouteAvailability.Available));
                Assert.That(review.Groups, Is.Empty);
                var item = review.Occurrences[1];
                Assert.That(item.Disposition, Is.EqualTo(CoveredByAvailableRoute));
                Assert.That(item.AvailableAncestor, Is.SameAs(analysis.Root));
                Assert.That(item.Finding.Reason, Is.EqualTo(PairDenied));
                Assert.That(item.Rewrite, Is.EqualTo(ComplianceReviewRewrite.Conflict));
                Assert.That(item.EffectiveTerm, Is.Null);
                Assert.That(item.AliasTarget!.Text, Is.EqualTo(P));
                Assert.That(item.DisplayTerm, Is.EqualTo(source));
                Assert.That(item.Matches.Select(hit => hit.Roles), Is.EqualTo(new[] {
                    SourceLeft, SourceExact, RejectedTargetLeft, RejectedTargetExact
                }));
                Assert.That(item.Categories, Is.EqualTo(new[] { "source", "strong", "target" }));
            }
            var untagged = Inspect(source, WithCategories("{}")).Occurrences.Single();
            Assert.That(untagged.Disposition, Is.EqualTo(Untagged));
            Assert.That(untagged.Rewrite, Is.EqualTo(ComplianceReviewRewrite.Conflict));
            Assert.That(untagged.Finding.Reason, Is.EqualTo(AliasExceptionConflict));
            var denied = Inspect(source, policy);
            Assert.That(denied.Groups.Single().Kind, Is.EqualTo(ComplianceReviewGroupKind.Exception));
            Assert.That(denied.Groups.Single().Terms.Single().Occurrences.Single().Finding.Reason, Is.EqualTo(PairDenied));
        }
        [Test]
        public void KnownExceptionCasingAndUnresolvedOperandsHaveDistinctTypedForms() {
            const string text = "  DocumentRef-Doc:LicenseRef-local WITH llvm-exception OR " +
                "gpl-2.0-only+ WITH AdditionRef-vendor OR GPL-2.0-only WITH Unknown-exception OR BEYOND+";
            var review = ComplianceEngine.AnalyzeAlternatives(text, Policy).GetReviewConcerns();
            Assert.That(review.Occurrences, Has.Length.EqualTo(4));
            var item = review.Occurrences[0];
            Assert.That(item.SourceTerm.OperandKind, Is.EqualTo(SpdxExpressionKind.Reference));
            Assert.That(item.SourceTerm.Identifier, Is.EqualTo("DocumentRef-Doc:LicenseRef-local"));
            Assert.That(item.SourceTerm.ExceptionIdentifier, Is.EqualTo("LLVM-exception"));
            Assert.That(item.SourceTerm.OrLater, Is.False);
            Assert.That(item.Finding.Children.Single().Reason, Is.EqualTo(ReferenceUnresolved));
            Assert.That(item.EffectiveTerm, Is.Null);
            Assert.That(item.Span.Start, Is.EqualTo(2));
            var plus = review.Occurrences[1];
            Assert.That(plus.SourceTerm.OrLater, Is.True);
            Assert.That(plus.SourceTerm.ExceptionIdentifier, Is.EqualTo("AdditionRef-vendor"));
            Assert.That(plus.Matches, Is.Empty);
            var unknownException = review.Occurrences[2];
            Assert.That(unknownException.SourceTerm.ExceptionIdentifier, Is.EqualTo("Unknown-exception"));
            Assert.That(unknownException.Categories, Is.EqualTo(new[] { "strong" }));
            Assert.That(review.Groups.Single().Terms.Single().Occurrences.Single(), Is.SameAs(unknownException));
            var unknown = review.Occurrences[3];
            Assert.That(unknown.Finding.Reason, Is.EqualTo(UnknownId));
            Assert.That(unknown.SourceTerm.Identifier, Is.EqualTo("BEYOND"));
            Assert.That(unknown.SourceTerm.OrLater, Is.True);
            Assert.That(unknown.EffectiveTerm, Is.Null);
        }
        [Test]
        public void TermIdentityUsesValueAcrossAliasesCasingQueriesAndFactories() {
            const string text = "GPL-2.0 AND GPL-2.0-only AND gpl-2.0-only";
            var reviews = Both(text, Policy).SelectMany(analysis => new[] {
                analysis.GetReviewConcerns(), analysis.GetReviewConcerns()
            }).ToArray();
            var canonical = reviews[0].Occurrences[1].SourceTerm;
            IEquatable<ComplianceReviewTermIdentity> comparable = canonical;
            foreach(var review in reviews) {
                var alias = review.Occurrences[0];
                Assert.That(alias.SourceTerm, Is.Not.EqualTo(canonical));
                Assert.That(alias.AliasTarget == canonical, Is.True);
                Assert.That(review.Groups.Single().Terms.Single().Occurrences, Is.EqualTo(review.Occurrences));
                foreach(var occurrence in review.Occurrences) {
                    var effective = occurrence.EffectiveTerm!;
                    Assert.That(comparable.Equals(effective), Is.True);
                    Assert.That(effective.Equals((object)canonical), Is.True);
                    Assert.That(effective == canonical, Is.True);
                    Assert.That(canonical != effective, Is.False);
                    Assert.That(effective.GetHashCode(), Is.EqualTo(canonical.GetHashCode()));
                }
            }
            var effectiveTerms = reviews.SelectMany(review => review.Occurrences).Select(item => item.EffectiveTerm!);
            Assert.That(effectiveTerms.Distinct().Single(), Is.EqualTo(canonical));
            var indexes = new Dictionary<ComplianceReviewTermIdentity, string> { [canonical] = H };
            Assert.That(indexes[reviews[^1].Occurrences[0].AliasTarget!], Is.EqualTo(H));
            foreach(var analysis in Both(D + " AND gpl-2.0-only WITH classpath-exception-2.0", Policy)) {
                var review = analysis.GetReviewConcerns();
                var alias = review.Occurrences[0];
                var direct = review.Occurrences[1].SourceTerm;
                Assert.That(alias.EffectiveTerm == direct, Is.True);
                Assert.That(alias.AliasTarget == direct, Is.True);
                Assert.That(alias.EffectiveTerm!.GetHashCode(), Is.EqualTo(direct.GetHashCode()));
            }
        }
        [TestCase("GPL-2.0-only", "MIT")]
        [TestCase("GPL-2.0-only", "GPL-2.0-only+")]
        [TestCase("GPL-2.0-only", "GPL-2.0-only WITH LLVM-exception")]
        [TestCase("GPL-2.0-only WITH LLVM-exception", "GPL-2.0-only WITH Classpath-exception-2.0")]
        [TestCase("GPL-2.0-only WITH Unknown-exception", "GPL-2.0-only WITH unknown-exception")]
        [TestCase("LicenseRef-local", "DocumentRef-Doc:LicenseRef-local")]
        [TestCase("DocumentRef-Doc:LicenseRef-local", "DocumentRef-doc:LicenseRef-local")]
        [TestCase("DocumentRef-Doc:LicenseRef-local", "DocumentRef-Doc:LicenseRef-Local")]
        [TestCase("GPL-2.0-only", "LicenseRef-GPL-2.0-only")]
        public void TermIdentityDistinguishesComponents(string first, string second) {
            foreach(var analysis in Both(first + " AND " + second, Policy)) {
                var review = analysis.GetReviewConcerns();
                var left = review.Occurrences[0].SourceTerm;
                var right = review.Occurrences[1].SourceTerm;
                Assert.That(left.Equals(right), Is.False);
                Assert.That(left.Equals((object)right), Is.False);
                Assert.That(left.Equals(left.Text), Is.False);
                Assert.That(left == right, Is.False);
                Assert.That(right != left, Is.True);
                Assert.That(new HashSet<ComplianceReviewTermIdentity> { left, right }, Has.Count.EqualTo(2));
            }
        }
        [Test]
        public void TermIdentityEqualityHandlesNull() {
            var term = Inspect("MIT").Occurrences.Single().SourceTerm;
            ComplianceReviewTermIdentity? missing = null;
            Assert.That(term.Equals(missing), Is.False);
            Assert.That(term.Equals((object?)null), Is.False);
            Assert.That(term == missing, Is.False);
            Assert.That(missing == term, Is.False);
            Assert.That(term != missing, Is.True);
            Assert.That(missing != term, Is.True);
            Assert.That(missing == (ComplianceReviewTermIdentity?)null, Is.True);
            Assert.That(missing != (ComplianceReviewTermIdentity?)null, Is.False);
        }
        [Test]
        public void QualifiedReferenceIdentityUsesCanonicalExceptionAcrossQueries() {
            const string text = "DocumentRef-Doc:LicenseRef-local WITH llvm-exception";
            var fromText = ComplianceEngine.AnalyzeAlternatives(text, Policy).GetReviewConcerns().Occurrences.Single();
            var parsed = SpdxExpressionParser.Parse("(DocumentRef-Doc:LicenseRef-local WITH LLVM-exception)").Expression!;
            var fromParsed = ComplianceEngine.AnalyzeParsedAlternatives(parsed, Policy).GetReviewConcerns().Occurrences.Single();
            Assert.That(fromText.SourceTerm == fromParsed.SourceTerm, Is.True);
            Assert.That(fromText.SourceTerm.GetHashCode(), Is.EqualTo(fromParsed.SourceTerm.GetHashCode()));
        }
        [TestCase(false, 0)]
        [TestCase(false, 1)]
        [TestCase(true, 0)]
        [TestCase(true, 1)]
        public void BoundChoiceReportsOnlyTheCauseOfOmission(bool legacy, int selectedIndex) {
            const string text = "MIT OR ISC";
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"review-selection","allow":["MIT"],"termCategories":{"ISC":["classified"]}}
                """);
            ComplianceContext context = legacy ? new() { SelectedBranch = selectedIndex == 0 ? "MIT" : "ISC" } :
                new() { OrSelections = new(text, [new(0, text.Length, selectedIndex)]) };
            foreach(var analysis in Both(text, policy, context)) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(review.Choices.Single().SelectedIndex, Is.EqualTo(selectedIndex));
                var retained = review.Occurrences[selectedIndex];
                var discarded = review.Occurrences[1 - selectedIndex];
                Assert.That(discarded.Disposition, Is.EqualTo(DiscardedBySelection));
                Assert.That(discarded.AvailableAncestor, Is.Null);
                Assert.That(discarded.DiscardedBranch, Is.SameAs(discarded.EnclosingBranch));
                Assert.That(discarded.DiscardedBranch!.OperandIndex, Is.EqualTo(1 - selectedIndex));
                Assert.That(discarded.Alternative.Participation, Is.EqualTo(ComplianceRouteParticipation.Discarded));
                Assert.That(retained.DiscardedBranch, Is.Null);
                if(selectedIndex == 0) {
                    Assert.That(review.Groups, Is.Empty);
                    Assert.That(retained.Disposition, Is.EqualTo(CoveredByAvailableRoute));
                    Assert.That(retained.AvailableAncestor, Is.SameAs(analysis.Root));
                    Assert.That(discarded.Categories, Is.EqualTo(new[] { "classified" }));
                }
                else {
                    Assert.That(Describe(review), Is.EqualTo("cat:classified[ISC]"));
                    Assert.That(review.Groups.Single().Terms.Single().Occurrences.Single(), Is.SameAs(retained));
                    Assert.That(retained.Disposition, Is.EqualTo(Contributing));
                    Assert.That(retained.AvailableAncestor, Is.Null);
                    Assert.That(discarded.Alternative.Availability, Is.EqualTo(ComplianceRouteAvailability.Available));
                }
            }
        }
        [Test]
        public void NestedSelectionPreservesThePathToTheDiscardedBranch() {
            string boundChoice = Expand("MIT OR (G OR F)");
            string text = $"({boundChoice}) AND Apache-2.0";
            var context = new ComplianceContext { OrSelections = new(text, [new(1, boundChoice.Length, 0)]) };
            foreach(var analysis in Both(text, Policy, context)) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(review.Groups, Is.Empty);
                Assert.That(analysis.Root!.Availability, Is.EqualTo(ComplianceRouteAvailability.Available));
                Assert.That(review.Choices.Select(choice => choice.SelectedIndex), Is.EqualTo(new int?[] { 0, null }));
                foreach(var occurrence in new[] { review.Occurrences[1], review.Occurrences[2] }) {
                    var enclosingChoice = occurrence.EnclosingBranch!.Choice;
                    Assert.That(enclosingChoice, Is.SameAs(review.Choices[1]));
                    Assert.That(occurrence.Disposition, Is.EqualTo(DiscardedBySelection));
                    Assert.That(occurrence.AvailableAncestor, Is.Null);
                    Assert.That(occurrence.DiscardedBranch, Is.SameAs(enclosingChoice.EnclosingBranch));
                    Assert.That(occurrence.DiscardedBranch!.Choice, Is.SameAs(review.Choices[0]));
                    Assert.That(occurrence.DiscardedBranch.OperandIndex, Is.EqualTo(1));
                }
                foreach(var occurrence in new[] { review.Occurrences[0], review.Occurrences[3] }) {
                    Assert.That(occurrence.Disposition, Is.EqualTo(CoveredByAvailableRoute));
                    Assert.That(occurrence.AvailableAncestor, Is.SameAs(analysis.Root));
                    Assert.That(occurrence.DiscardedBranch, Is.Null);
                }
            }
        }
        [Test]
        public void OpenLocallyAvailableChoiceKeepsCoverageSeparateFromSelection() {
            var text = Expand("(MIT OR G) AND F AND U");
            foreach(var analysis in Both(text, Policy)) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(Describe(review), Is.EqualTo(Expand("cat:file[F]")));
                Assert.That(analysis.Root!.Availability, Is.EqualTo(ComplianceRouteAvailability.Unavailable));
                Assert.That(review.Choices.Single().SelectedIndex, Is.Null);
                Assert.That(review.Occurrences.Select(occurrence => occurrence.Disposition),
                    Is.EqualTo(new[] { CoveredByAvailableRoute, CoveredByAvailableRoute, Contributing, Untagged }));
                var ancestor = analysis.Root.Children[0];
                Assert.That(ancestor.Finding.Kind, Is.EqualTo(SpdxExpressionKind.Group));
                Assert.That(review.Occurrences.Select(occurrence => occurrence.AvailableAncestor),
                    Is.EqualTo(new[] { ancestor, ancestor, null, null }));
                Assert.That(review.Occurrences.Select(occurrence => occurrence.DiscardedBranch), Is.All.Null);
            }
        }
        [Test]
        public void SelectionsPruneOnlyAcceptedBranchesAndKeepTheirLocations() {
            var text = Expand("MIT OR G");
            foreach(var analysis in Both(text, Policy, new() { OrSelections = new(text, [new(0, text.Length, 0)]) })) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Groups, Is.Empty);
                Assert.That(review.Choices.Single().SelectedIndex, Is.Zero);
                Assert.That(review.Choices.Single().ComparisonPerformed, Is.False);
                var discarded = review.Occurrences[1];
                Assert.That(discarded.Disposition, Is.EqualTo(DiscardedBySelection));
                Assert.That(discarded.Categories, Is.EqualTo(new[] { "strong" }));
                Assert.That(discarded.DiscardedBranch, Is.SameAs(discarded.EnclosingBranch));
                Assert.That(discarded.DiscardedBranch!.OperandIndex, Is.EqualTo(1));
            }
            foreach(var analysis in Both(text, Policy, new() { OrSelections = new(text, [new(0, text.Length, 1)]) })) {
                var review = analysis.GetReviewConcerns();
                Assert.That(Describe(review), Is.EqualTo(Expand("cat:strong[G]")));
                Assert.That(review.Choices.Single().ContributingOperandIndexes, Is.EqualTo(new[] { 1 }));
                Assert.That(review.Occurrences[0].Disposition, Is.EqualTo(DiscardedBySelection));
                Assert.That(review.Occurrences[1].Alternative.Participation, Is.EqualTo(ComplianceRouteParticipation.Active));
            }
            var nested = Expand("(G OR L) OR F");
            var partial = new OrSelectionSet(nested, [new(0, nested.Length, 0)]);
            var result = Inspect("(G OR L) OR F", context: new() { OrSelections = partial });
            Assert.That(Describe(result), Is.EqualTo(Expand("mix[G,L]")));
            Assert.That(result.Choices[0].ContributingOperandIndexes, Is.EqualTo(new[] { 0 }));
            Assert.That(result.Choices[1].EnclosingBranch!.Choice, Is.SameAs(result.Choices[0]));
            Assert.That(result.Occurrences[0].GoverningMixedChoice, Is.SameAs(result.Choices[1]));
            var inactive = new OrSelectionSet(nested, [new(0, nested.Length, 1), new(1, G.Length + 4 + L.Length, 0)]);
            foreach(var analysis in Both(nested, Policy, new() { OrSelections = inactive })) {
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                var issue = review.Issues.Single();
                Assert.That(issue.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding));
                Assert.That(issue.Span, Is.Null);
                Assert.That(review.Groups, Is.Empty);
            }
        }
        [Test]
        public void PreferencesAndPresenceAreIndependentOfLocalPruning() {
            var analysis = ComplianceEngine.AnalyzeAlternatives("Apache-2.0 OR mit", Policy);
            Assert.That(analysis.GetRecommendation(new(["Apache-2.0", "MIT"])).Recommendation!.LicenseId, Is.EqualTo("Apache-2.0"));
            Assert.That(analysis.GetRecommendation(ComplianceLicensePreferences.Empty).Status, Is.EqualTo(ComplianceRecommendationStatus.Disabled));
            Assert.That(analysis.GetReviewConcerns().Groups, Is.Empty);
            var policy = WithCategories($$"""{"MIT":["approved"],"{{G}}":["strong"]}""", $"\"globalProhibitions\":[\"{G}\"],");
            var text = Expand("MIT OR G");
            var bound = new OrSelectionSet(text, [new(0, text.Length, 0)]);
            foreach(var item in Both(text, policy, new() { OrSelections = bound })) {
                var result = item.GetReviewConcerns();
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(result.Issues, Is.Empty);
                Assert.That(item.Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                Assert.That(item.GetRecommendation().Status, Is.EqualTo(ComplianceRecommendationStatus.Blocked));
                Assert.That(result.Groups, Is.Empty);
                Assert.That(result.Occurrences[0].Categories, Is.EqualTo(new[] { "approved" }));
                Assert.That(result.Occurrences[0].Disposition, Is.EqualTo(CoveredByAvailableRoute));
                Assert.That(result.Occurrences[1].Disposition, Is.EqualTo(DiscardedBySelection));
            }
        }
        [Test]
        public void PendingFailedAndVerifiedDeliveryAndProfileOverridesUseLocalEvidence() {
            const string digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            var policy = WithCategories($$"""{"MIT":["approved"],"OFL-1.1":["notice"],"{{G}}":["strong"],"{{P}}":["pair"]}""",
                $$"""
                  "notice":{"license":"OFL-1.1","file":"NOTICE","sha256":"{{digest}}"},
                  "profiles":{"verified-pair":{"allowExactPairs":["{{P}}"]},"restricted":{"allow":[]} },
                """);
            var pending = Inspect("OFL-1.1 OR G", policy);
            Assert.That(Describe(pending), Is.EqualTo(Expand("mix[G,OFL-1.1]")));
            Assert.That(pending.Alternatives.Availability, Is.EqualTo(ComplianceRouteAvailability.RequiresEvidence));
            Assert.That(pending.Occurrences[0].Finding.Reason, Is.EqualTo(NoticeUnverified));
            var verified = new NoticeDelivery("verified", true, [new("NOTICE", digest)]);
            var fulfilled = Inspect("OFL-1.1 OR G", policy, context: new() { Delivery = verified });
            Assert.That(fulfilled.Groups, Is.Empty);
            Assert.That(fulfilled.Occurrences[0].Finding.Reason, Is.EqualTo(NoticeVerified));
            var failed = new NoticeDelivery("failed", true, [new("NOTICE", new string('b', 64))]);
            var rejected = Inspect("OFL-1.1 OR G", policy, context: new() { Delivery = failed });
            Assert.That(Describe(rejected), Is.EqualTo(Describe(pending)));
            Assert.That(rejected.Occurrences[0].Finding.Reason, Is.EqualTo(NoticeMismatch));
            var overridden = Inspect("MIT AND G", policy, context: new() { Profile = "restricted" });
            Assert.That(Describe(overridden), Is.EqualTo(Expand("cat:approved[MIT]|cat:strong[G]")));
            var exactPair = Inspect("P OR G", policy, context: new() { Profile = "verified-pair" });
            Assert.That(exactPair.Groups, Is.Empty);
            Assert.That(exactPair.Occurrences[0].Finding.Reason, Is.EqualTo(PairAllowed));
            Assert.That(exactPair.Occurrences[0].Disposition, Is.EqualTo(CoveredByAvailableRoute));
        }
        [TestCase(null, FieldMissing)]
        [TestCase("", FieldEmpty)]
        [TestCase(" ", InvalidSyntax)]
        [TestCase("NONE", FieldNone)]
        [TestCase("NOASSERTION", FieldNoassertion)]
        [TestCase("MIT OR (", InvalidSyntax)]
        public void UnadmittedFieldsKeepTheirExactNativeEvidence(string? text, ComplianceReason reason) {
            var analysis = ComplianceEngine.AnalyzeAlternatives(text, Policy);
            var result = analysis.GetReviewConcerns();
            Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
            var issue = result.Issues.Single();
            Assert.That(issue.Reason, Is.EqualTo(reason));
            Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding));
            Assert.That(result.Occurrences, Is.Empty);
            Assert.That(result.Choices, Is.Empty);
            Assert.That(result.Groups, Is.Empty);
        }
        [Test]
        public void PresenceAndSelectionWrappersRetainIndependentNativeGaps() {
            var policy = WithCategories("{}", $"\"globalProhibitions\":[\"{G}\"],");
            var text = Expand("(MIT OR G)");
            foreach(var analysis in Both(text, policy, new() { SelectedBranch = "not a branch" })) {
                var result = analysis.GetReviewConcerns();
                Assert.That(analysis.Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                var issue = result.Issues.Single();
                Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding.Children.Single().Children.Single()));
                Assert.That(issue.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(issue.Span!.Value.Start, Is.EqualTo(1));
                Assert.That(result.Groups, Is.Empty);
            }
            var stale = new OrSelectionSet(text + " ", []);
            foreach(var analysis in Both(text, policy, new() { OrSelections = stale })) {
                Assert.That(analysis.Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                var issue = analysis.GetReviewConcerns().Issues.Single();
                Assert.That(issue.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding.Children.Single()));
            }
            foreach(var analysis in Both(text, policy, new() { Profile = "missing", OrSelections = stale, SelectedBranch = "MIT" })) {
                var result = analysis.GetReviewConcerns();
                Assert.That(analysis.Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                Assert.That(result.Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { SelectionMismatch, ProfileUnconfigured }));
                Assert.That(result.Issues[1].Finding, Is.SameAs(analysis.Evaluation.Finding.Children[0].Children[0]));
            }
            foreach(var analysis in Both(text, policy, new() { Profile = "missing", OrSelections = stale })) {
                Assert.That(analysis.GetReviewConcerns().Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { ProfileUnconfigured }));
            }
        }
        [TestCase(false)]
        [TestCase(true)]
        public void AmbiguousLegacyChoiceReportsTheOriginalOrThroughNestedGroups(bool presence) {
            const string text = " (((MIT OR MIT OR (ISC OR MIT)))) ";
            var policy = presence ? WithCategories("{}", "\"globalProhibitions\":[\"ISC\"],") : Policy;
            foreach(var analysis in Both(text, policy, new() { SelectedBranch = "MIT" })) {
                Assert.That(analysis.Root, Is.Null);
                var review = analysis.GetReviewConcerns();
                Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                var finding = analysis.Evaluation.Finding;
                if(presence)
                    finding = finding.Children.Single();
                var choice = finding.Children.Single().Children.Single().Children.Single();
                Assert.That(choice.Kind, Is.EqualTo(SpdxExpressionKind.Or));
                Assert.That(choice.Children[2].Children.Single().Reason, Is.EqualTo(ChoiceRequired));
                var issue = review.Issues.Single();
                Assert.That(issue.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(issue.Finding, Is.SameAs(choice));
                Assert.That((issue.Span!.Value.Start, issue.Span.Value.Length), Is.EqualTo((4, 26)));
                Assert.That(review.Choices, Is.Empty);
                Assert.That(review.Occurrences, Is.Empty);
                Assert.That(review.Groups, Is.Empty);
                Assert.Throws<OperationCanceledException>(() => analysis.GetReviewConcerns(cancellationToken: new(true)));
            }
        }
        [Test]
        public void PrecedenceFollowsActualAdmissionAndReportsEveryKnownGap() {
            const string text = "MIT OR GPL-3.0-only";
            const string limited = """{"schemaVersion":2,"id":"review-limits","maxExpressionCharacters":3""";
            var policy = Fixtures.Policy(limited + ",\"globalProhibitions\":[\"GPL-3.0-only\"]}");
            var skipped = Fixtures.Policy(limited + "}");
            var context = new ComplianceContext { Profile = "missing" };
            foreach(var analysis in Both(text, skipped, context)) {
                var result = analysis.GetReviewConcerns();
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
                var issue = result.Issues.Single();
                Assert.That(issue.Reason, Is.EqualTo(ProfileUnconfigured));
                Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding));
                var structural = analysis.GetCategoryAnalysis();
                Assert.That(structural.IsComplete, Is.False);
                Assert.That(structural.Occurrences, Is.Empty);
            }
            foreach(var analysis in Both(text, policy, context)) {
                var result = analysis.GetReviewConcerns();
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
                Assert.That(result.Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { LimitExceeded, ProfileUnconfigured }));
                Assert.That(result.Issues[0].Finding!.Diagnostics.Single().Limit!.Kind, Is.EqualTo(SpdxParseLimitKind.InputLength));
                Assert.That(result.Issues[1].Finding, Is.Null);
                Assert.That(result.Groups, Is.Empty);
            }
            var malformed = ComplianceEngine.AnalyzeAlternatives("M (", policy, context).GetReviewConcerns();
            Assert.That(malformed.Status, Is.EqualTo(ComplianceReviewStatus.Unavailable));
            Assert.That(malformed.Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { InvalidSyntax, ProfileUnconfigured }));
            var selection = new ComplianceContext { Profile = "missing", OrSelections = new(text, []) };
            foreach(var analysis in Both(text, policy, selection)) {
                var result = analysis.GetReviewConcerns();
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
                Assert.That(result.Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { LimitExceeded, ProfileUnconfigured }));
                Assert.That(result.Issues[0].Finding, Is.SameAs(analysis.Evaluation.Finding));
                Assert.That(result.Issues[1].Finding, Is.Null);
                Assert.That(analysis.Root, Is.Null);
                Assert.That(analysis.GetAllowedRoute(), Is.Null);
                Assert.That(analysis.GetCategoryAnalysis().IsComplete, Is.False);
            }
            var stale = new ComplianceContext { Profile = "missing", OrSelections = new("MIT OR GPL-2.0-only", []) };
            foreach(var analysis in Both(text, policy, stale)) {
                var result = analysis.GetReviewConcerns();
                Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
                Assert.That(result.Issues.Select(issue => issue.Reason), Is.EqualTo(new[] { SelectionMismatch, LimitExceeded, ProfileUnconfigured }));
                Assert.That(result.Issues[0].Finding, Is.SameAs(analysis.Evaluation.Finding));
                Assert.That(result.Issues[1].Finding, Is.SameAs(analysis.Evaluation.Finding.Children.Single()));
                Assert.That(result.Issues[2].Finding, Is.Null);
            }
        }
        [Test]
        public void SchemaOneDenialAndUnknownsCanFullyExplainZeroGroups() {
            var policy = Fixtures.Policy("""{"schemaVersion":1,"id":"original","deny":["GPL-3.0-only"]}""");
            var review = Inspect("G AND U", policy);
            Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(review.Groups, Is.Empty);
            Assert.That(review.Alternatives.Evaluation.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(review.Occurrences.Select(item => item.Disposition), Is.EqualTo(new[] { Untagged, Untagged }));
            Assert.That(review.Occurrences.Select(item => item.Finding.Reason), Is.EqualTo(new[] { ListedDeny, ReferenceUnresolved }));
        }
        [TestCase(null)]
        [TestCase("")]
        [TestCase(" padded")]
        public void InvalidComparisonOptionsAreRejected(string? id) {
            var analysis = ComplianceEngine.AnalyzeAlternatives(null, Policy);
            var invalid = new ImmutableArray<string>[] { [id!], ["one", "one"] };
            foreach(var ids in invalid) {
                var legacy = Assert.Throws<ArgumentException>(() => analysis.GetCategoryAnalysis(new() { IgnoredComparisonCategories = ids }));
                var review = Assert.Throws<ArgumentException>(() => analysis.GetReviewConcerns(new() { IgnoredComparisonCategories = ids }));
                Assert.That(review!.ParamName, Is.EqualTo("options"));
                Assert.That(review.Message, Is.EqualTo(legacy!.Message));
                var token = new CancellationToken(true);
                Assert.Throws<OperationCanceledException>(() => analysis.GetCategoryAnalysis(new() { IgnoredComparisonCategories = ids }, token));
                Assert.Throws<OperationCanceledException>(() => analysis.GetReviewConcerns(new() { IgnoredComparisonCategories = ids }, token));
            }
            Assert.Throws<ArgumentOutOfRangeException>(() => analysis.GetReviewConcerns(new() { MaxGroupMemberships = 0 }));
        }
        [TestCase(0)]
        [TestCase(-1)]
        public void CategoryWorkBudgetMustBePositive(int maxCategoryWork) {
            var analysis = ComplianceEngine.AnalyzeAlternatives(null, Policy);
            var options = new ComplianceReviewOptions { MaxCategoryWork = maxCategoryWork };
            var thrown = Assert.Throws<ArgumentOutOfRangeException>(() => analysis.GetReviewConcerns(options));
            Assert.That(thrown!.ParamName, Is.EqualTo(nameof(ComplianceReviewOptions.MaxCategoryWork)));
            Assert.Throws<OperationCanceledException>(() => analysis.GetReviewConcerns(options, new(true)));
        }
        [Test]
        public void CancellationTakesPrecedenceOnCompleteAndUnavailablePaths() {
            var token = new CancellationToken(true);
            foreach(string? text in new[] { "MIT", "MIT OR (", null }) {
                var analysis = ComplianceEngine.AnalyzeAlternatives(text, Policy);
                var thrown = Assert.Throws<OperationCanceledException>(() => analysis.GetReviewConcerns(cancellationToken: token));
                Assert.That(thrown!.CancellationToken, Is.EqualTo(token));
                Assert.Throws<OperationCanceledException>(() => analysis.GetReviewConcerns(new() { MaxGroupMemberships = 0 }, token));
            }
        }
        [Test]
        public void ConcurrentQueriesKeepOptionsAndResultsIndependent() {
            var analysis = ComplianceEngine.AnalyzeAlternatives(Expand("(P OR L) AND G"), Policy);
            string before = JsonSerializer.Serialize(analysis.Evaluation);
            var outcomes = new string[32];
            Parallel.For(0, outcomes.Length, i => {
                var result = analysis.GetReviewConcerns(new() { GroupMixedAlternatives = i % 2 == 0 });
                outcomes[i] = Describe(result);
                Assert.That(result.Occurrences[0].GoverningMixedChoice, Is.SameAs(result.Choices.Single()));
            });
            for(int i = 0; i < outcomes.Length; i++)
                Assert.That(outcomes[i], Is.EqualTo(Expand(i % 2 == 0 ? "mix[P,L]|cat:strong[G]" : "pair[P]|cat:library[L]|cat:strong[G]")));
            Assert.That(JsonSerializer.Serialize(analysis.Evaluation), Is.EqualTo(before));
        }
        [Test]
        public void NativeLimitsAreIncompleteWithTheOriginalDiagnosticInBothFactories() {
            var cases = new[] {
                (new string(' ', 65_534) + "MIT", SpdxParseLimitKind.InputLength),
                ("LicenseRef-" + new string('a', 257), SpdxParseLimitKind.IdentifierLength),
                (string.Join(" OR ", Enumerable.Repeat("M+", 5_500)), SpdxParseLimitKind.Tokens),
                (string.Join(" OR ", Enumerable.Repeat("M", 8_192)), SpdxParseLimitKind.Nodes),
                (new string('(', 65) + "MIT" + new string(')', 65), SpdxParseLimitKind.ParenthesisDepth)
            };
            var permissive = new SpdxParseOptions {
                MaxInputLength = 100_000,
                MaxIdentifierLength = 1_000,
                MaxTokens = 30_000,
                MaxNodes = 15_000,
                MaxParenthesisDepth = 256
            };
            foreach(var (text, kind) in cases) {
                var parsed = SpdxExpressionParser.Parse(text, permissive).Expression!;
                var analyses = new[] { ComplianceEngine.AnalyzeAlternatives(text, Policy), ComplianceEngine.AnalyzeParsedAlternatives(parsed, Policy) };
                foreach(var analysis in analyses) {
                    var review = analysis.GetReviewConcerns();
                    Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete), kind.ToString());
                    var issue = review.Issues.Single();
                    Assert.That(issue.Reason, Is.EqualTo(LimitExceeded));
                    Assert.That(issue.Finding, Is.SameAs(analysis.Evaluation.Finding));
                    var diagnostic = issue.Finding!.Diagnostics.Single();
                    Assert.That(diagnostic.Limit!.Kind, Is.EqualTo(kind));
                    Assert.That(issue.Span, Is.EqualTo(diagnostic.Span));
                    Assert.That(review.Groups, Is.Empty);
                }
            }
        }
        [Test]
        public void MembershipBudgetIsInclusiveAndCountsOnlyEmittedDistinctLinks() {
            var policy = WithCategories($$"""{"{{G}}":["shared","strong"],"{{H}}":["shared"],"{{P}}":["strong","shared"],"{{L}}":["library"]}""");
            var simple = Inspect("G AND P", policy, new() { MaxGroupMemberships = 3 });
            Assert.That(simple.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(Describe(simple), Is.EqualTo(Expand("pair[P]|cat:shared[G]|cat:strong[G]")));
            var under = Inspect("G AND P", policy, new() { MaxGroupMemberships = 2 });
            Assert.That(under.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
            var issue = under.Issues.Single();
            Assert.That((issue.Kind, issue.Limit, issue.ObservedLowerBound), Is.EqualTo(
                (ComplianceReviewIssueKind.GroupMembershipLimit, 2, 3L)));
            Assert.That(issue.Span!.Value.Start, Is.EqualTo(17));
            Assert.That(under.Groups, Is.Empty);
            Assert.That(under.Occurrences, Is.Empty);
            Assert.That(under.Alternatives.Evaluation.IsComplete, Is.True);
            var ungrouped = Inspect("G AND P", policy, new() { MaxGroupMemberships = 3, GroupExceptionPairs = false });
            Assert.That(ungrouped.Issues.Single().ObservedLowerBound, Is.EqualTo(4L));
            var mixed = Inspect("P OR L", policy, new() { MaxGroupMemberships = 2, GroupExceptionPairs = false });
            Assert.That(Describe(mixed), Is.EqualTo(Expand("mix[P,L]")));
            var covered = Inspect("MIT OR G", policy, new() { MaxGroupMemberships = 1 });
            Assert.That(covered.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(covered.Groups, Is.Empty);
        }
        [Test]
        public void DefaultBudgetHandlesLargeSharedTagSetsBeforeMaterializingFanOut() {
            var tags = JsonSerializer.Serialize(Enumerable.Range(0, 1_024).Select(i => $"tag-{i:D4}"));
            var policy = Fixtures.Policy($$"""{"schemaVersion":2,"id":"fanout","termCategories":{"ISC":{{tags}}} }""");
            string limit = string.Join(" AND ", Enumerable.Repeat("ISC", 64));
            var exact = ComplianceEngine.AnalyzeAlternatives(limit, policy).GetReviewConcerns();
            Assert.That(exact.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(exact.Groups, Has.Length.EqualTo(1_024));
            Assert.That(exact.Groups.Sum(group => group.Terms.Single().Occurrences.Length), Is.EqualTo(65_536));
            Assert.That(exact.Groups[0].Terms[0].Occurrences[0], Is.SameAs(exact.Groups[^1].Terms[0].Occurrences[0]));
            Assert.That(exact.Occurrences[0].Matches.Single(), Is.SameAs(exact.Occurrences[^1].Matches.Single()));
            var overflow = ComplianceEngine.AnalyzeAlternatives(string.Join(" AND ", Enumerable.Repeat("ISC", 4_096)), policy).GetReviewConcerns();
            Assert.That(overflow.Groups, Is.Empty);
            Assert.That(overflow.Issues.Single().ObservedLowerBound, Is.EqualTo(66_560L));
            Assert.That(overflow.Issues.Single().Kind, Is.EqualTo(ComplianceReviewIssueKind.GroupMembershipLimit));
            var pairs = string.Join(" AND ", Enumerable.Range(0, 1_300).Select(i => $"ISC WITH Unknown-{i:D4}"));
            var reused = ComplianceEngine.AnalyzeAlternatives(pairs, policy).GetReviewConcerns();
            Assert.That(reused.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(reused.Groups.Single().Terms, Has.Length.EqualTo(1_300));
            Assert.That(reused.Occurrences[0].Matches.Single(), Is.SameAs(reused.Occurrences[^1].Matches.Single()));
            Assert.That(reused.Occurrences[0].Categories, Is.EqualTo(reused.Occurrences[^1].Categories));
        }
        [Test]
        public void CategoryWorkBudgetCanBeRetriedAtTheExactBoundaryWithTheSameGrouping() {
            foreach(var analysis in Both(Expand("G OR H"), Policy)) {
                var options = new ComplianceReviewOptions {
                    MaxCategoryWork = 2,
                    MaxGroupMemberships = 2,
                    GroupMixedAlternatives = false,
                    GroupExceptionPairs = false,
                    IgnoredComparisonCategories = ["unknown-category"]
                };
                var failed = analysis.GetReviewConcerns(options);
                Assert.That(failed.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
                var issue = failed.Issues.Single();
                Assert.That(issue.Kind, Is.EqualTo(ComplianceReviewIssueKind.CategoryWorkLimit));
                Assert.That(issue.Limit, Is.EqualTo(2));
                Assert.That(issue.ObservedLowerBound, Is.EqualTo(3L));
                Assert.That(issue.Span!.Value.Start, Is.EqualTo(16));
                Assert.That(failed.Groups, Is.Empty);
                Assert.That(failed.Options, Is.Not.SameAs(options));
                Assert.That(failed.Options.MaxCategoryWork, Is.EqualTo(options.MaxCategoryWork));
                Assert.That(failed.Options.MaxGroupMemberships, Is.EqualTo(options.MaxGroupMemberships));
                Assert.That(failed.Options.GroupMixedAlternatives, Is.EqualTo(options.GroupMixedAlternatives));
                Assert.That(failed.Options.GroupExceptionPairs, Is.EqualTo(options.GroupExceptionPairs));
                Assert.That(failed.Options.IgnoredComparisonCategories, Is.EqualTo(options.IgnoredComparisonCategories));
                var exact = analysis.GetReviewConcerns(new() {
                    MaxCategoryWork = 3,
                    MaxGroupMemberships = failed.Options.MaxGroupMemberships,
                    GroupMixedAlternatives = failed.Options.GroupMixedAlternatives,
                    GroupExceptionPairs = failed.Options.GroupExceptionPairs,
                    IgnoredComparisonCategories = failed.Options.IgnoredComparisonCategories
                });
                Assert.That(exact.Options.MaxCategoryWork, Is.EqualTo(3));
                Assert.That(exact.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
                Assert.That(exact.Issues, Is.Empty);
                Assert.That(exact.Alternatives, Is.SameAs(failed.Alternatives));
                Assert.That(Describe(exact), Is.EqualTo(Expand("cat:strong[H,G]")));
                Assert.That(Describe(exact), Is.EqualTo(Describe(analysis.GetReviewConcerns())));
                var limitedGroups = analysis.GetReviewConcerns(new() { MaxCategoryWork = 3, MaxGroupMemberships = 1 });
                Assert.That(limitedGroups.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
                Assert.That(limitedGroups.Issues.Single().Kind, Is.EqualTo(ComplianceReviewIssueKind.GroupMembershipLimit));
            }
        }
        [Test]
        public void CategoryWorkHasAnIndependentCeilingBeforeGroupAssembly() {
            var tags = JsonSerializer.Serialize(Enumerable.Range(0, 512).Select(i => $"tag-{i:D3}"));
            var policy = Fixtures.Policy($$"""{"schemaVersion":2,"id":"comparison","termCategories":{"MIT":{{tags}},"ISC":{{tags}}} }""");
            var text = string.Join(" AND ", Enumerable.Repeat("(MIT OR ISC)", 2_047));
            var analysis = ComplianceEngine.AnalyzeAlternatives(text, policy);
            var review = analysis.GetReviewConcerns(new() { MaxGroupMemberships = int.MaxValue });
            Assert.That(analysis.Evaluation.IsComplete, Is.True);
            Assert.That(review.Status, Is.EqualTo(ComplianceReviewStatus.Incomplete));
            var issue = review.Issues.Single();
            Assert.That(issue.Kind, Is.EqualTo(ComplianceReviewIssueKind.CategoryWorkLimit));
            Assert.That(review.Options.MaxCategoryWork, Is.EqualTo(1_048_576));
            Assert.That(issue.Limit, Is.EqualTo(1_048_576));
            Assert.That(issue.ObservedLowerBound, Is.EqualTo(1_048_577L));
            Assert.That(review.Groups, Is.Empty);
            Assert.That(review.Choices, Is.Empty);
        }
        [Test]
        public void HandlesLongFlatAndNestedShapesAndSharesIndependentChoicePaths() {
            var flat = Inspect(string.Join(" OR ", Enumerable.Repeat("G", 4_000)));
            Assert.That(flat.Status, Is.EqualTo(ComplianceReviewStatus.Complete));
            Assert.That(flat.Groups.Single().Terms.Single().Occurrences, Has.Length.EqualTo(4_000));
            Assert.That(flat.Choices.Single().ContributingOperandIndexes, Has.Length.EqualTo(4_000));
            Assert.That(flat.Choices.Single().IsMixed, Is.False);
            var nested = Inspect(new string('(', 64) + "G" + new string(')', 64));
            Assert.That(nested.Occurrences.Single().Span.Start, Is.EqualTo(64));
            var independent = Inspect(string.Join(" AND ", Enumerable.Repeat("(G OR L)", 500)));
            Assert.That(independent.Choices, Has.Length.EqualTo(500));
            Assert.That(independent.Choices.All(choice => choice.EnclosingBranch is null), Is.True);
            Assert.That(independent.Groups.Single().Terms[0].Occurrences.Select(item => item.GoverningMixedChoice),
                Is.EqualTo(independent.Choices));
        }
        [Test]
        public void GeneratedTreesMatchAnIndependentOccurrenceOracle() {
            var random = new Random(217);
            var options = new[] {
                new ComplianceReviewOptions(), new() { GroupMixedAlternatives = false },
                new() { GroupExceptionPairs = false, IgnoredComparisonCategories = ["strong"] },
                new() { GroupMixedAlternatives = false, GroupExceptionPairs = false }
            };
            for(int i = 0; i < 180; i++) {
                var source = new StringBuilder(" \t");
                var tree = Generate(random, source, 4);
                source.Append("\r\n");
                var applied = options[i % options.Length];
                var remaining = OracleResidual(tree, applied.IgnoredComparisonCategories);
                var expected = remaining.SelectMany(item => OracleGroups(item, applied).Select(key => (key, item.Term, item.Offset)))
                    .OrderBy(item => item.key, StringComparer.Ordinal).ThenBy(item => item.Term, StringComparer.Ordinal).ThenBy(item => item.Offset);
                string text = source.ToString();
                foreach(var analysis in Both(text, Policy)) {
                    var result = analysis.GetReviewConcerns(applied);
                    Assert.That(result.Status, Is.EqualTo(ComplianceReviewStatus.Complete), text);
                    Assert.That(analysis.Availability == ComplianceRouteAvailability.Available, Is.EqualTo(tree.Allows), text);
                    var actual = result.Groups.SelectMany(group => group.Terms.SelectMany(term =>
                        term.Occurrences.Select(item => (key: GroupKey(group), Term: term.DisplayTerm, Offset: item.Span.Start))))
                        .OrderBy(item => item.key, StringComparer.Ordinal).ThenBy(item => item.Term, StringComparer.Ordinal).ThenBy(item => item.Offset);
                    Assert.That(actual, Is.EqualTo(expected), text);
                    Assert.That(result.Occurrences.Where(item => item.GoverningMixedChoice is not null).Select(item => item.Span.Start),
                        Is.EqualTo(remaining.Where(item => item.Mixed).Select(item => item.Offset)), text);
                }
            }
        }
        static OracleNode Generate(Random random, StringBuilder source, int depth) {
            if(depth == 0 || random.Next(4) == 0) {
                var (token, term, tag, pair, allows) = random.Next(8) switch {
                    0 => ("mIt", "MIT", null, false, true),
                    1 => (G, G, "strong", false, false),
                    2 => (H, H, "strong", false, false),
                    3 => (L, L, "library", false, false),
                    4 => (F, F, "file", false, false),
                    5 => (U, U, null, false, false),
                    6 => (D, P, "strong", true, false),
                    _ => ("gpl-2.0-only\tWITH\r\nclasspath-exception-2.0", P, "strong", true, false)
                };
                var atom = new OracleAtom(term, tag, pair, source.Length);
                source.Append(token);
                return new(atom, [], false, allows);
            }
            bool disjunction = random.Next(2) == 0;
            var children = new OracleNode[random.Next(2, 4)];
            source.Append('(');
            for(int i = 0; i < children.Length; i++) {
                if(i != 0)
                    source.Append(disjunction ? "\tOR " : " AND\t");
                children[i] = Generate(random, source, depth - 1);
            }
            source.Append(')');
            bool allowsRoute = disjunction ? children.Any(child => child.Allows) : children.All(child => child.Allows);
            return new(null, children, disjunction, allowsRoute);
        }
        static List<OracleAtom> OracleResidual(OracleNode node, ImmutableArray<string> ignored) {
            if(node.Allows)
                return [];
            if(node.Atom is { } atom)
                return atom.Tag is null ? [] : [atom];
            var branches = node.Children.Select(child => OracleResidual(child, ignored)).ToArray();
            var flattened = branches.SelectMany(branch => branch).ToList();
            if(node.Disjunction) {
                var signatures = branches.Select(branch => string.Join(',', branch.Select(item => item.Tag!)
                    .Where(tag => !ignored.Contains(tag)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)));
                bool differing = signatures.Where(signature => signature.Length != 0).Distinct(StringComparer.Ordinal).Count() > 1;
                if(differing || flattened.Any(item => item.Mixed)) {
                    foreach(var item in flattened)
                        item.Mixed = true;
                }
            }
            return flattened;
        }
        static string[] OracleGroups(OracleAtom item, ComplianceReviewOptions options) {
            if(options.GroupMixedAlternatives && item.Mixed)
                return ["mix"];
            if(options.GroupExceptionPairs && item.Pair)
                return ["pair"];
            return ["cat:" + item.Tag];
        }
        sealed record OracleNode(OracleAtom? Atom, OracleNode[] Children, bool Disjunction, bool Allows);
        sealed record OracleAtom(string Term, string? Tag, bool Pair, int Offset) {
            internal bool Mixed { get; set; }
        }
        static CompliancePolicy WithCategories(string categories, string settings = "") {
            var fixture = Settings[..Settings.IndexOf("\"termCategories\"", StringComparison.Ordinal)];
            return Fixtures.Policy(fixture + settings + "\"termCategories\":" + categories + "}");
        }
        static ComplianceReviewAnalysis Inspect(string source, CompliancePolicy? policy = null, ComplianceReviewOptions? options = null,
            ComplianceContext? context = null) {
            return ComplianceEngine.AnalyzeAlternatives(Expand(source), policy ?? Policy, context).GetReviewConcerns(options);
        }
        static IEnumerable<ComplianceAlternativeAnalysis> Both(string text, CompliancePolicy policy, ComplianceContext? context = null) {
            yield return ComplianceEngine.AnalyzeAlternatives(text, policy, context);
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            yield return ComplianceEngine.AnalyzeParsedAlternatives(parsed, policy, context);
        }
        static string Describe(ComplianceReviewAnalysis review) {
            return string.Join('|', review.Groups.Select(group =>
                $"{GroupKey(group)}[{string.Join(',', group.Terms.Select(term => term.DisplayTerm))}]"));
        }
        static string DescribeGroupsWithRanges(ComplianceReviewAnalysis review) {
            return string.Join('|', review.Groups.Select(group =>
                $"{GroupKey(group)}[{string.Join(',', group.Terms.Select(DescribeTermWithRanges))}]"));
        }
        static string DescribeTermWithRanges(ComplianceReviewTerm term) {
            var ranges = term.Occurrences.Select(item => $"{item.Span.Start}+{item.Span.Length}");
            return $"{term.DisplayTerm}({string.Join(',', ranges)})";
        }
        static string GroupKey(ComplianceReviewGroup group) {
            return group.Kind switch {
                ComplianceReviewGroupKind.MixedAlternatives => "mix",
                ComplianceReviewGroupKind.Exception => "pair",
                _ => "cat:" + group.CategoryId
            };
        }
        static string Expand(string symbols) {
            return Regex.Replace(symbols, @"\b[GHLFCPDU]\b", match => match.Value switch {
                "G" => G,
                "H" => H,
                "L" => L,
                "F" => F,
                "C" => C,
                "P" => P,
                "D" => D,
                "U" => U,
                _ => throw new InvalidOperationException()
            });
        }
    }
}
