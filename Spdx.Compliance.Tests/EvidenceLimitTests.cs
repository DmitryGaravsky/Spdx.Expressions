using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class EvidenceLimitTests {
        const string SimplePolicy = """{"schemaVersion":2,"id":"evidence","allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"]}""";
        [TestCase(1, 0, false)]
        [TestCase(2, 1, false)]
        [TestCase(3, 2, true)]
        [TestCase(4, 2, true)]
        public void EntryLimitReadsOneLookaheadWithoutAccessingItsValue(int ceiling, int processed, bool complete) {
            var sequence = new CountingEvidence(2, processed);
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy), sequence,
                limits: new() { MaxLicenseEvidenceEntries = ceiling });
            Assert.That(sequence.Enumerations, Is.EqualTo(1));
            Assert.That(sequence.Moves, Is.EqualTo(processed + 1));
            Assert.That(sequence.Reads, Is.EqualTo(processed));
            Assert.That(sequence.Disposed, Is.True);
            Assert.That(result.AdditionalEvidence.Length, Is.EqualTo(processed));
            Assert.That(result.Coverage.ProcessedCount, Is.EqualTo(processed + 1));
            Assert.That(result.Coverage.TotalCount, Is.EqualTo(complete ? 3 : (int?)null));
            Assert.That(result.Coverage.IsEnumerationComplete, Is.EqualTo(complete));
            if(!complete) {
                var cause = OnlyLimit(result);
                Assert.That(cause.EvidenceIndex, Is.EqualTo(ceiling));
                Assert.That(cause.EvidenceKey, Is.Null);
                Assert.That(result.Coverage.FirstSkippedIndex, Is.EqualTo(ceiling));
                AssertLimit(cause, LicenseEvidenceLimitKind.Entries, ceiling, ceiling + 1L);
            }
        }
        [Test]
        public void EntryLimitBoundsAnInfiniteSource() {
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy), EndlessEvidence(),
                limits: new() { MaxLicenseEvidenceEntries = 4 });
            Assert.That(result.AdditionalEvidence.Select(source => source.Evidence.Key), Is.EqualTo(new[] { "0", "1", "2" }));
            AssertLimit(OnlyLimit(result), LicenseEvidenceLimitKind.Entries, 4, 5);
        }
        [TestCase(10, false)]
        [TestCase(11, true)]
        public void InputCharactersIncludeSourceAttributionAndSurrogatePairs(int ceiling, bool complete) {
            var observed = LicenseEvidence.Uninterpreted("o", "🎵") with {
                OriginKey = "g",
                Document = "d",
                Location = "xy",
                Applicability = LicenseEvidenceApplicability.Applicable
            };
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy), [observed],
                limits: new() { MaxLicenseEvidenceCharacters = ceiling });
            Assert.That(result.Coverage.IsComplete, Is.EqualTo(complete));
            Assert.That(result.AdditionalEvidence.Length, Is.EqualTo(complete ? 1 : 0));
            if(!complete) {
                var limit = OnlyLimit(result);
                AssertLimit(limit, LicenseEvidenceLimitKind.InputCharacters, ceiling, 11);
                Assert.That(limit.EvidenceIndex, Is.EqualTo(1));
                Assert.That(limit.EvidenceKey, Is.Null);
                Assert.That(result.Coverage.FirstSkippedIndex, Is.EqualTo(1));
            }
        }
        [Test]
        public void OversizedPrimaryDoesNotHideAnAdmittedConclusionOrRetainItsOwnKey() {
            var primary = Primary() with { Location = new string('x', 100) };
            var concluded = LicenseEvidence.FromExpression("c", "GPL-3.0-only") with { Role = LicenseEvidenceRole.Concluded };
            var result = EvidenceProcessing.Evaluate(primary, Fixtures.Policy(SimplePolicy),
                [Observed("o", "MIT")], new() { Conclusion = concluded }, limits: new() { MaxLicenseEvidenceCharacters = 20 });
            Assert.That(result.Primary, Is.Null);
            Assert.That(result.ConclusionSource!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(result.AdditionalEvidence.Single().PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.NotCompared));
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
            Assert.That(result.Coverage.TotalCount, Is.EqualTo(3));
            Assert.That(result.Coverage.ProcessedCount, Is.EqualTo(2));
            Assert.That(result.Coverage.IsEnumerationComplete, Is.True);
            var limit = OnlyLimit(result);
            Assert.That(limit.EvidenceIndex, Is.Zero);
            Assert.That(limit.EvidenceKey, Is.Null);
            AssertLimit(limit, LicenseEvidenceLimitKind.InputCharacters, 20, 104);
        }
        [Test]
        public void TooLargeSelectionIsReportedWithoutRetainingTheRequestedText() {
            var requested = new ConclusionSelection("p", new(new string('x', 100), []));
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy), options: new() { Selection = requested },
                limits: new() { MaxLicenseEvidenceCharacters = 5 });
            Assert.That(result.Primary!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.HasRequestedSelection, Is.True);
            Assert.That(result.RequestedSelection, Is.Null);
            Assert.That(result.SelectedPrimary, Is.Null);
            Assert.That(result.Coverage.IsEvaluationComplete, Is.True);
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
            var cause = OnlyLimit(result);
            Assert.That(cause.EvidenceIndex, Is.Zero);
            Assert.That(cause.EvidenceKey, Is.EqualTo("p"));
            AssertLimit(cause, LicenseEvidenceLimitKind.InputCharacters, 5, 105);
        }
        [TestCase(2, false)]
        [TestCase(3, true)]
        public void ProjectionChargesUtf16BeforeRetainingTextAndDoesNotInventComparisonWork(int ceiling, bool complete) {
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy),
                limits: new() { MaxLicenseEvidenceProjectedCharacters = ceiling });
            Assert.That(result.Primary!.IndependentEvaluation?.Finding.Operand, Is.EqualTo(complete ? "MIT" : null));
            Assert.That(result.Coverage.IsEvaluationComplete, Is.EqualTo(complete));
            Assert.That(result.Coverage.IsComparisonComplete, Is.True);
            if(!complete) {
                var cause = OnlyLimit(result);
                AssertLimit(cause, LicenseEvidenceLimitKind.ProjectedCharacters, ceiling, 3);
                Assert.That(cause.EvidenceIndex, Is.Zero);
                Assert.That(cause.EvidenceKey, Is.EqualTo("p"));
                Assert.That((cause.Limit!.Span?.Start, cause.Limit.Span?.Length), Is.EqualTo((0, 3)));
            }
        }
        [Test]
        public void ProjectionExhaustionKeepsKnownAliasPresenceAndChecksTheOtherFixedSource() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"presence",
                 "termAliases":{"GPL-2.0":"MIT"},
                 "globalProhibitions":["MIT WITH LLVM-exception","GPL-3.0-only"]}
                """);
            var primary = Primary("GPL-2.0 WITH LLVM-exception");
            var conclusion = Primary("GPL-3.0-only", "c") with { Role = LicenseEvidenceRole.Concluded };
            var result = EvidenceProcessing.Evaluate(primary, policy, options: new() { Conclusion = conclusion },
                limits: new() { MaxLicenseEvidenceProjectedCharacters = 1 });
            var causes = result.Causes.Where(cause => cause.Finding.Reason == ProhibitedPresence).ToArray();
            Assert.That(causes.Select(cause => (cause.EvidenceKey, cause.ProhibitedTerm)),
                Is.EqualTo(new[] { ("p", "MIT WITH LLVM-exception"), ("c", "GPL-3.0-only") }));
            Assert.That(causes[0].Finding.Operand, Is.Null);
            Assert.That((causes[0].Finding.Span?.Start, causes[0].Finding.Span?.Length), Is.EqualTo((0, 27)));
            Assert.That(result.Primary!.IsPresenceCheckComplete, Is.True);
            Assert.That(result.ConclusionSource!.IsPresenceCheckComplete, Is.True);
            Assert.That(result.Primary.IndependentEvaluation, Is.Null);
            Assert.That(result.ConclusionSource.IndependentEvaluation, Is.Null);
            Assert.That(result.Coverage.IsComplete, Is.False);
            Assert.That(OnlyLimit(result).Limit!.Kind, Is.EqualTo(LicenseEvidenceLimitKind.ProjectedCharacters));
        }
        [TestCase(5, false)]
        [TestCase(6, true)]
        public void AProvenPresenceHitSurvivesTheWorkLimitOnRecordingItsCause(int ceiling, bool presenceComplete) {
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"presence-work","globalProhibitions":["MIT"]}""");
            var result = EvidenceProcessing.Evaluate(Primary(), policy, limits: new() { MaxLicenseEvidenceWork = ceiling });
            var match = result.Causes.Single(cause => cause.Finding.Reason == ProhibitedPresence);
            Assert.That((match.EvidenceIndex, match.EvidenceKey, match.ProhibitedTerm), Is.EqualTo((0, "p", "MIT")));
            Assert.That((match.Finding.Span?.Start, match.Finding.Span?.Length), Is.EqualTo((0, 3)));
            Assert.That(match.Finding.Operand, Is.EqualTo(presenceComplete ? "MIT" : null));
            Assert.That(result.Primary!.IsPresenceCheckComplete, Is.EqualTo(presenceComplete));
            Assert.That(result.Primary.IndependentEvaluation, Is.Null);
            Assert.That(result.Coverage.IsComparisonComplete, Is.True);
            AssertLimit(OnlyLimit(result), LicenseEvidenceLimitKind.EvaluationWork, ceiling, ceiling + 1L);
        }
        [TestCase(11, false)]
        [TestCase(12, true)]
        public void PresenceCheckingAfterProjectionExhaustionStillPaysForDiagnosticFacts(int ceiling, bool secondPresenceComplete) {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"presence-work-and-text","globalProhibitions":["GPL-3.0-only","MIT"]}
                """);
            var result = EvidenceProcessing.Evaluate(Primary("GPL-3.0-only"), policy,
                options: new() { Conclusion = Primary("MIT", "c") },
                limits: new() { MaxLicenseEvidenceWork = ceiling, MaxLicenseEvidenceProjectedCharacters = 1 });
            var hits = result.Causes.Where(cause => cause.Finding.Reason == ProhibitedPresence).ToArray();
            Assert.That(hits.Select(cause => (cause.EvidenceKey, cause.ProhibitedTerm)),
                Is.EqualTo(new[] { ("p", "GPL-3.0-only"), ("c", "MIT") }));
            Assert.That((hits[1].Finding.Span?.Start, hits[1].Finding.Span?.Length), Is.EqualTo((0, 3)));
            Assert.That(hits[1].Finding.Operand, Is.Null);
            Assert.That(result.Primary!.IsPresenceCheckComplete, Is.True);
            Assert.That(result.ConclusionSource!.IsPresenceCheckComplete, Is.EqualTo(secondPresenceComplete));
            var projection = result.Causes.Single(cause => cause.Limit?.Kind == LicenseEvidenceLimitKind.ProjectedCharacters);
            Assert.That(projection.EvidenceIndex, Is.Zero);
            var work = result.Causes.SingleOrDefault(cause => cause.Limit?.Kind == LicenseEvidenceLimitKind.EvaluationWork);
            if(secondPresenceComplete)
                Assert.That(work, Is.Null);
            else {
                Assert.That(work, Is.Not.Null);
                Assert.That((work!.EvidenceIndex, work.EvidenceKey), Is.EqualTo((1, "c")));
                AssertLimit(work, LicenseEvidenceLimitKind.EvaluationWork, 11, 12);
            }
        }
        [Test]
        public void ADeclaredUnavailablePartnerSurvivesEarlierProjectionExhaustion() {
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy),
                options: new() { Conclusion = LicenseEvidence.Unavailable("c") },
                limits: new() { MaxLicenseEvidenceProjectedCharacters = 1 });
            Assert.That(result.ConclusionSource!.Evidence.Kind, Is.EqualTo(LicenseEvidenceKind.Unavailable));
            Assert.That(result.Causes.Any(cause => cause.EvidenceKey == "c" && cause.Finding.Reason == EvidenceSourceIncomplete), Is.True);
            Assert.That(result.Coverage.IsSourceComplete, Is.False);
        }
        [TestCase(false)]
        [TestCase(true)]
        public void NativeLimitsKeepTheirOriginalDetailsAndPermitIndependentEvaluation(bool parsed) {
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"native","maxExpressionCharacters":5,"allow":["MIT"]}""");
            const string text = "  MIT ";
            var primary = parsed ? LicenseEvidence.FromParsed("p", SpdxExpressionParser.Parse(text).Expression!) : Primary(text);
            var result = EvidenceProcessing.Evaluate(primary, policy, [Observed("o", "MIT")]);
            var cause = result.Causes.Single(item => item.Finding.Reason == LimitExceeded);
            Assert.That(cause.EvidenceKey, Is.EqualTo("p"));
            Assert.That(cause.Limit, Is.Null);
            var threshold = cause.Finding.Diagnostics.Single().Limit!;
            Assert.That((threshold.Kind, threshold.Limit, threshold.Observed), Is.EqualTo((SpdxParseLimitKind.InputLength, 5, 6)));
            Assert.That(result.AdditionalEvidence.Single().IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.Coverage.FirstSkippedIndex, Is.Null);
            Assert.That(result.Coverage.IsEnumerationComplete, Is.True);
            Assert.That(result.Coverage.IsEvaluationComplete, Is.False);
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
        }
        [Test]
        public void NoticeWorkIsReservedBeforeExpansionAndCompletesAtTheBoundary() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"notice-budget","notices":[
                  {"terms":["MIT"],"file":"NOTICE-1","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
                  {"terms":["MIT"],"file":"NOTICE-2","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
                ]}
                """);
            var partial = EvidenceProcessing.Evaluate(Primary(), policy, limits: new() { MaxLicenseEvidenceWork = 6 });
            var complete = EvidenceProcessing.Evaluate(Primary(), policy, limits: new() { MaxLicenseEvidenceWork = 7 });
            Assert.That(partial.Primary!.IndependentEvaluation, Is.Null);
            AssertLimit(OnlyLimit(partial), LicenseEvidenceLimitKind.EvaluationWork, 6, 7);
            Assert.That(complete.Primary!.IndependentEvaluation!.Finding.NoticeRequirements!.Value.Length, Is.EqualTo(2));
            Assert.That(complete.Coverage.IsComplete, Is.True);
        }
        [TestCase(45, false)]
        [TestCase(46, true)]
        public void NoticePairTextAndOperandBothCountTowardsProjection(int ceiling, bool complete) {
            const string text = "MIT WITH LLVM-exception";
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"notice-pair","allowExactPairs":["MIT WITH LLVM-exception"],
                 "notices":[{"terms":["MIT WITH LLVM-exception"],"file":"NOTICE","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}
                """);
            var result = EvidenceProcessing.Evaluate(Primary(text), policy,
                limits: new() { MaxLicenseEvidenceProjectedCharacters = ceiling });
            Assert.That(result.Coverage.IsEvaluationComplete, Is.EqualTo(complete));
            if(!complete) {
                AssertLimit(OnlyLimit(result), LicenseEvidenceLimitKind.ProjectedCharacters, ceiling, 46);
                return;
            }
            var notice = result.Primary!.IndependentEvaluation!.Finding.NoticeRequirements!.Value.Single();
            Assert.That((notice.ConfiguredTerm, notice.EffectiveTerm), Is.EqualTo((text, text)));
        }
        [Test]
        public void ReferenceResolutionReservesWorkBeforeExpandingAnIndexedSource() {
            var policy = Fixtures.Policy(SimplePolicy);
            var references = new ComplianceReferenceEvidence(["doc"], [new("doc", "X", "MIT"u8)], []);
            var primary = Primary("LicenseRef-X") with { Document = "doc" };
            var scoped = EvidenceProcessing.Evaluate(primary, policy, context: new() { References = references },
                limits: new() { MaxLicenseEvidenceWork = 4 });
            var unscoped = EvidenceProcessing.Evaluate(primary with { Document = null }, policy, context: new() { References = references },
                limits: new() { MaxLicenseEvidenceWork = 4 });
            var complete = EvidenceProcessing.Evaluate(primary, policy, context: new() { References = references });
            var cause = OnlyLimit(scoped);
            AssertLimit(cause, LicenseEvidenceLimitKind.EvaluationWork, 4, 5);
            Assert.That((cause.Limit!.Span?.Start, cause.Limit.Span?.Length), Is.EqualTo((0, 12)));
            Assert.That(unscoped.Primary!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ReferenceUnresolved));
            Assert.That(complete.Primary!.IndependentEvaluation!.Finding.Reference!.Status, Is.EqualTo(SpdxReferenceResolutionStatus.Resolved));
        }
        [Test]
        public void TruncatedPairKeepsOrdinaryFindingsWithoutPromotingAnUnverifiedSelectedDenial() {
            const string text = "MIT OR GPL-3.0-only";
            var expression = SpdxExpressionParser.Parse(text).Expression!;
            var selection = new ConclusionSelection("p", new(text, [new OrSelection(expression.Root.Span, 1)]));
            var result = EvidenceProcessing.Evaluate(Primary(text), Fixtures.Policy(SimplePolicy),
                options: new() { Selection = selection, Conclusion = Primary("MIT", "c") },
                limits: new() { MaxLicenseEvidenceProjectedCharacters = 40 });
            Assert.That(result.Primary!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(result.ConclusionSource!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.Conclusion, Is.Null);
            Assert.That(result.SelectedPrimary, Is.Null);
            Assert.That(result.Causes.Any(cause => cause.Finding.Decision == ComplianceDecision.Deny), Is.False);
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
            var limit = OnlyLimit(result);
            Assert.That(limit.EvidenceIndex, Is.Zero);
            Assert.That(limit.EvidenceKey, Is.EqualTo("p"));
            Assert.That((limit.Limit!.Span?.Start, limit.Limit.Span?.Length), Is.EqualTo((7, 12)));
        }
        [Test]
        public void SelectionRejectionOutlivesComparisonExhaustion() {
            var result = EvidenceProcessing.Evaluate(Primary(), Fixtures.Policy(SimplePolicy),
                options: new() { Selection = new("foreign", new("MIT", [])), Conclusion = Primary("MIT", "c") },
                limits: new() { MaxLicenseEvidenceWork = 11 });
            Assert.That(result.Primary!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.ConclusionSource!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ListedAllow));
            Assert.That(result.Conclusion, Is.Null);
            Assert.That(result.Causes.Single(cause => cause.Finding.Reason == SelectionMismatch).EvidenceKey, Is.EqualTo("p"));
            Assert.That(OnlyLimit(result).Limit!.Kind, Is.EqualTo(LicenseEvidenceLimitKind.EvaluationWork));
        }
        [Test]
        public void ACompletedSoleSelectionSurvivesAnAdditionalEntryLimit() {
            const string text = "MIT OR GPL-3.0-only";
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var selection = new ConclusionSelection("p", new(text, [new OrSelection(parsed.Root.Span, 1)]));
            var result = EvidenceProcessing.Evaluate(Primary(text), Fixtures.Policy(SimplePolicy), [Observed("o", "MIT")],
                new() { Selection = selection }, limits: new() { MaxLicenseEvidenceEntries = 1 });
            Assert.That(result.Primary!.IndependentEvaluation!.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(result.SelectedPrimary!.Finding.Reason, Is.EqualTo(ChoiceDenied));
            Assert.That(result.Causes.Any(cause => cause.Finding.Reason == SelectionMismatch), Is.False);
            AssertLimit(OnlyLimit(result), LicenseEvidenceLimitKind.Entries, 1, 2);
        }
        [Test]
        public void ProcessedObservationsCompareAgainstAnAcceptedConclusionBeforeReadingTheTail() {
            const string text = "MIT OR Apache-2.0";
            var selection = new ConclusionSelection("p", new(text, [new OrSelection(0, text.Length, 0)]));
            var result = EvidenceProcessing.Evaluate(Primary(text), Fixtures.Policy(SimplePolicy),
                [Observed("o", "MIT"), Observed("skipped", "Apache-2.0")],
                new() { Conclusion = Primary("MIT", "c"), Selection = selection }, limits: new() { MaxLicenseEvidenceEntries = 3 });
            Assert.That(result.Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            var processed = result.AdditionalEvidence.Single();
            Assert.That(processed.PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(processed.ConclusionMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
            Assert.That(OnlyLimit(result).EvidenceIndex, Is.EqualTo(3));
        }
        [Test]
        public void BudgetCountersReportLowerBoundsBeyondInt32WithoutOverflow() {
            var budget = new EvidenceBudget(new() { MaxLicenseEvidenceWork = int.MaxValue, MaxLicenseEvidenceProjectedCharacters = int.MaxValue });
            budget.TakeWork(int.MaxValue);
            budget.TakeProjectedCharacters(int.MaxValue, null);
            var work = Assert.Throws<EvidenceLimitException>(() => budget.TakeWork())!;
            var projected = Assert.Throws<EvidenceLimitException>(() => budget.TakeProjectedCharacters(1, null))!;
            Assert.That(work.Limit.ObservedLowerBound, Is.EqualTo((long)int.MaxValue + 1));
            Assert.That(projected.Limit.ObservedLowerBound, Is.EqualTo((long)int.MaxValue + 1));
        }
        [TestCase(0)]
        [TestCase(-1)]
        public void EvidenceLimitsRejectNonpositiveValues(int maximum) {
            var policy = Fixtures.Policy(SimplePolicy);
            Assert.Throws<ArgumentOutOfRangeException>(() => EvidenceProcessing.Evaluate(Primary(), policy,
                limits: new() { MaxLicenseEvidenceEntries = maximum }));
            Assert.Throws<ArgumentOutOfRangeException>(() => EvidenceProcessing.Evaluate(Primary(), policy,
                limits: new() { MaxLicenseEvidenceCharacters = maximum }));
            Assert.Throws<ArgumentOutOfRangeException>(() => EvidenceProcessing.Evaluate(Primary(), policy,
                limits: new() { MaxLicenseEvidenceWork = maximum }));
            Assert.Throws<ArgumentOutOfRangeException>(() => EvidenceProcessing.Evaluate(Primary(), policy,
                limits: new() { MaxLicenseEvidenceProjectedCharacters = maximum }));
        }
        [Test]
        public void CancellationOnTheLastMoveNextIsObserved() {
            using(var cancel = new CancellationTokenSource()) {
                var policy = Fixtures.Policy(SimplePolicy);
                var exception = Assert.Throws<OperationCanceledException>(() => EvidenceProcessing.Evaluate(Primary(), policy,
                    CancelAtEnd(cancel), cancellationToken: cancel.Token));
                Assert.That(exception!.CancellationToken, Is.EqualTo(cancel.Token));
            }
        }
        [Test]
        public void EnumeratorExceptionsArePropagatedAndTheEnumeratorIsReleased() {
            var policy = Fixtures.Policy(SimplePolicy);
            var failure = new InvalidOperationException("Enumerator failure.");
            bool disposed = false;
            IEnumerable<LicenseEvidence> Fail() {
                try {
                    yield return Observed("o", "MIT");
                    throw failure;
                }
                finally { disposed = true; }
            }
            Assert.That(Assert.Throws<InvalidOperationException>(() => EvidenceProcessing.Evaluate(Primary(), policy, Fail())),
                Is.SameAs(failure));
            Assert.That(disposed, Is.True);
        }
        [Test]
        public void CallerCoverageFlagsAndUnknownApplicabilityRemainIndependentOfLimits() {
            var policy = Fixtures.Policy(SimplePolicy);
            var result = EvidenceProcessing.Evaluate(Primary(), policy, [LicenseEvidence.Unavailable("o")],
                new() { IsInputAnalysisComplete = false });
            Assert.That(result.Coverage.IsSourceComplete, Is.True);
            Assert.That(result.Coverage.IsInputAnalysisComplete, Is.False);
            Assert.That(result.Coverage.IsEnumerationComplete, Is.True);
            Assert.That(result.Coverage.IsEvaluationComplete, Is.True);
            Assert.That(result.Coverage.IsComparisonComplete, Is.True);
            Assert.That(result.Causes.Any(cause => cause.Finding.Reason == EvidenceAnalysisIncomplete && cause.EvidenceIndex is null), Is.True);
            Assert.That(result.Causes.Any(cause => cause.Finding.Reason == EvidenceApplicabilityUnknown && cause.EvidenceIndex == 1), Is.True);
            Assert.That(result.Causes.All(cause => cause.Limit is null), Is.True);
        }
        [Test]
        public void DetailedLegacyCycloneDxReportsTheWorkThatStopsProcessingFirst() {
            var policy = Fixtures.Policy(SimplePolicy);
            using(var stream = Fixtures.Json("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"licenses":[{"expression":"MIT"}]}]}
                """)) {
                var limits = new ComplianceLimits { MaxLicenseEvidenceWork = 1, MaxLicenseEvidenceProjectedCharacters = 1 };
                var result = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, limits: limits);
                Assert.That(result.IsComplete, Is.False);
                Assert.That(result.Report.Findings.Single().Evaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
                Assert.That(result.Report.EvidenceLimits.Single().Limit.Kind, Is.EqualTo(LicenseEvidenceLimitKind.EvaluationWork));
            }
        }
        static LicenseEvidence Primary(string text = "MIT", string key = "p") {
            return LicenseEvidence.FromExpression(key, text);
        }
        static LicenseEvidence Observed(string key, string text) {
            return LicenseEvidence.FromExpression(key, text) with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable
            };
        }
        static IEnumerable<LicenseEvidence> EndlessEvidence() {
            for(int index = 0; ; index++)
                yield return Observed(index.ToString(System.Globalization.CultureInfo.InvariantCulture), "MIT");
        }
        static IEnumerable<LicenseEvidence> CancelAtEnd(CancellationTokenSource cancel) {
            yield return Observed("o", "MIT");
            cancel.Cancel();
        }
        static LicenseEvidenceCause OnlyLimit(EvidenceAnalysis result) {
            return result.Causes.Single(cause => cause.Limit is not null);
        }
        static void AssertLimit(LicenseEvidenceCause cause, LicenseEvidenceLimitKind kind, int limit, long observed) {
            Assert.That(cause.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That((cause.Limit!.Kind, cause.Limit.Limit, cause.Limit.ObservedLowerBound), Is.EqualTo((kind, limit, observed)));
        }
        sealed class CountingEvidence(int length, int readable) : IEnumerable<LicenseEvidence>, IEnumerator<LicenseEvidence> {
            public int Enumerations { get; set; }
            public int Moves { get; set; }
            public int Reads { get; set; }
            public bool Disposed { get; set; }
            public LicenseEvidence Current {
                get {
                    if(++Reads > readable)
                        throw new InvalidOperationException("The lookahead value must not be read.");
                    return Observed(Reads.ToString(System.Globalization.CultureInfo.InvariantCulture), "MIT");
                }
            }
            object IEnumerator.Current => Current;
            public IEnumerator<LicenseEvidence> GetEnumerator() {
                if(++Enumerations > 1)
                    throw new InvalidOperationException("The evidence sequence can only be enumerated once.");
                return this;
            }
            IEnumerator IEnumerable.GetEnumerator() {
                return GetEnumerator();
            }
            public bool MoveNext() {
                return ++Moves <= length;
            }
            public void Reset() {
                throw new NotSupportedException();
            }
            public void Dispose() {
                Disposed = true;
            }
        }
    }
}
