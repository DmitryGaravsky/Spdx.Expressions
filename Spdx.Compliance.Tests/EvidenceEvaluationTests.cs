using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class EvidenceEvaluationTests {
        const string PolicyJson = """
            {"schemaVersion":2,"id":"evidence","allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"],
             "globalProhibitions":["AGPL-3.0-only"],"notices":[{"terms":["OFL-1.1"],
             "file":"NOTICE","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}
            """;
        [TestCase(null, Unknown, FieldMissing)]
        [TestCase("", Invalid, FieldEmpty)]
        [TestCase("NONE", Review, FieldNone)]
        [TestCase("NOASSERTION", Unknown, FieldNoassertion)]
        [TestCase("MIT", Allow, ListedAllow)]
        [TestCase("MIT OR Apache-2.0", Conditional, ChoiceRequired)]
        [TestCase("  GPL-3.0-only ", Deny, ListedDeny)]
        [TestCase("MIT AND OFL-1.1", Conditional, AndConditional)]
        [TestCase("MIT+", Review, OrLaterUnlisted)]
        [TestCase("Example-Unknown", Review, UnknownId)]
        [TestCase("GPL-2.0", Review, DeprecatedId)]
        [TestCase("GPL-2.0-only WITH LLVM-exception", Review, PairUnlisted)]
        [TestCase("DocumentRef-A:LicenseRef-local", Review, ReferenceUnresolved)]
        [TestCase("MIT OR (", Invalid, InvalidSyntax)]
        public void SingleExpressionUsesExistingPolicyAndPreservesSource(string? text, ComplianceDecision decision, ComplianceReason reason) {
            var policy = Fixtures.Policy(PolicyJson);
            var main = LicenseEvidence.FromExpression("primary", text);
            var ordinary = ComplianceEngine.Evaluate(text, policy);
            var result = ComplianceEngine.EvaluateEvidence(main, policy);
            Assert.That(result.Primary!.Evidence, Is.SameAs(main));
            Assert.That(result.Primary.Status, Is.EqualTo(LicenseEvidenceStatus.Evaluated));
            Assert.That(result.Primary.Evaluation, Is.SameAs(result.BaseEvaluation));
            Assert.That(result.EffectiveEvaluation, Is.SameAs(result.BaseEvaluation));
            Assert.That(result.EffectiveEvaluation.IsComplete, Is.True);
            Assert.That(result.EffectiveEvaluation.SourceKey, Is.EqualTo("primary"));
            Assert.That(result.EffectiveEvaluation.SourceText, Is.EqualTo(text));
            Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.EqualTo(decision));
            Assert.That(result.EffectiveEvaluation.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.EffectiveEvaluation.Finding.Span, Is.EqualTo(ordinary.Finding.Span));
            Assert.That(result.EffectiveEvaluation.GetActionSummary().CurrentActions.Select(action => (action.Kind, action.Span)),
                Is.EqualTo(ordinary.GetActionSummary().CurrentActions.Select(action => (action.Kind, action.Span))));
            Assert.That(result.Causes, Does.Contain(result.EffectiveCause));
            Assert.That(result.EffectiveCause.EvidenceIndex, Is.Zero);
        }
        [TestCase("MIT", Allow)]
        [TestCase("MIT OR OFL-1.1", Conditional)]
        [TestCase("BSD-3-Clause", Review)]
        [TestCase(null, Unknown)]
        [TestCase("MIT OR (", Invalid)]
        [TestCase("GPL-3.0-only AND OFL-1.1", Deny)]
        public void AppliesDecisionPrecedenceAcrossBaseOutcomes(string? text, ComplianceDecision expectedBase) {
            var policy = Fixtures.Policy(PolicyJson);
            var main = LicenseEvidence.FromExpression("primary", text);
            var issue = text is null or "MIT OR (" ? "Apache-2.0 OR (" : "Apache-2.0";
            var observation = Observed("observation", issue);
            var review = ComplianceEngine.EvaluateEvidence(main, policy, [observation]);
            Assert.That(review.BaseEvaluation!.Finding.Decision, Is.EqualTo(expectedBase));
            Assert.That(review.EffectiveEvaluation.Finding.Decision,
                Is.EqualTo(expectedBase is Deny or Invalid ? expectedBase : Review));
            Assert.That(review.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(review.IsComplete, Is.True);
            var incomplete = ComplianceEngine.EvaluateEvidence(main, policy, [observation], new() { IsInputAnalysisComplete = false });
            Assert.That(incomplete.EffectiveEvaluation.Finding.Decision,
                Is.EqualTo(expectedBase is Deny or Invalid ? expectedBase : Unknown));
            Assert.That(incomplete.IsComplete, Is.False);
            Assert.That(incomplete.EffectiveEvaluation.IsComplete, Is.False);
            Assert.That(incomplete.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(incomplete.Causes.Any(cause => cause.Finding.Reason == (text is null or "MIT OR (" ? EvidenceUninterpreted : SourceConflict)),
                Is.True);
            var presence = ComplianceEngine.EvaluateEvidence(main, policy, [observation, Observed("presence", "MIT OR AGPL-3.0-only")],
                new() { IsInputAnalysisComplete = false });
            Assert.That(presence.EffectiveEvaluation.Finding.Decision, Is.EqualTo(Deny));
            Assert.That(presence.EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(presence.EffectiveCause.ProhibitedTerm, Is.EqualTo("AGPL-3.0-only"));
            Assert.That(presence.EffectiveCause.EvidenceIndex, Is.EqualTo(2));
            Assert.That(presence.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(presence.BaseEvaluation!.GetActionSummary().CurrentActions.Select(action => action.Kind),
                Is.EqualTo(review.BaseEvaluation.GetActionSummary().CurrentActions.Select(action => action.Kind)));
        }
        [Test]
        public void ObservationsDoNotTakeOverAnAbsentFieldOrMakeAnOrdinaryDenialMandatory() {
            var policy = Fixtures.Policy(PolicyJson);
            var missing = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", null), policy, [Observed("allow", "MIT")]);
            Assert.That(missing.EffectiveCause.Finding.Reason, Is.EqualTo(FieldMissing));
            Assert.That(missing.AdditionalEvidence.Single().PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.NotCompared));
            var conflict = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "MIT"), policy, [Observed("deny", "GPL-3.0-only")]);
            Assert.That(conflict.EffectiveCause.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(conflict.AdditionalEvidence.Single().Evaluation!.Finding.Decision, Is.EqualTo(Deny));
        }
        [Test]
        public void MissingProfileIsRecordedAlongsideRequiredFieldFailure() {
            var result = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "MIT OR ("), Fixtures.Policy(PolicyJson),
                context: new() { Profile = "absent" });
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(InvalidSyntax));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == ProfileUnconfigured), Is.EqualTo(1));
            Assert.That(result.IsComplete, Is.True);
        }
        [Test]
        public void ParsedPrimaryAndEquivalentObservationRetainTheirOwnSourceTextAndScope() {
            var policy = Fixtures.Policy(PolicyJson);
            const string text = " (MIT AND (Apache-2.0 AND MIT)) ";
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var primary = LicenseEvidence.FromParsed("primary", parsed) with { OriginKey = "file", ExpressionStart = 5 };
            var additional = Observed("equivalent", "(mit AND Apache-2.0) AND MIT") with { OriginKey = "file", ExpressionStart = 50 };
            var result = ComplianceEngine.EvaluateEvidence(primary, policy, [additional]);
            Assert.That(result.Primary!.Evidence.ParsedExpression, Is.SameAs(parsed));
            Assert.That(result.EffectiveCause.EvidenceKey, Is.EqualTo("primary"));
            Assert.That(result.EffectiveEvaluation.Finding.Reason, Is.EqualTo(AndAllAllowed));
            Assert.That(result.AdditionalEvidence.Single().Evidence, Is.SameAs(additional));
            Assert.That(result.AdditionalEvidence.Single().PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
            Assert.That(result.AdditionalEvidence.Single().Evaluation!.SourceText, Is.EqualTo(additional.Text));
        }
        [Test]
        public void EqualOriginDoesNotHideConflictingDeclarationsOrFirstOccurrence() {
            var main = LicenseEvidence.FromIdentifier("primary", "MIT") with { OriginKey = "origin" };
            var first = Observed("first", "Apache-2.0") with { Role = LicenseEvidenceRole.Declared, OriginKey = "origin" };
            var second = Observed("second", "GPL-3.0-only") with { Role = LicenseEvidenceRole.Declared, OriginKey = "origin" };
            foreach(var order in new[] { new[] { first, second }, new[] { second, first } }) {
                var result = ComplianceEngine.EvaluateEvidence(main, Fixtures.Policy(PolicyJson), order);
                Assert.That(result.EffectiveCause.EvidenceKey, Is.EqualTo(order[0].Key));
                Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(SourceConflict));
                Assert.That(result.Causes.Where(cause => cause.Finding.Reason == SourceConflict).Select(cause => cause.EvidenceKey),
                    Is.EqualTo(order.Select(source => source.Key)));
            }
        }
        [Test]
        public void SignificantSourceStatusesDoNotConflateReviewAndIncompleteAcquisition() {
            var policy = Fixtures.Policy(PolicyJson);
            var main = LicenseEvidence.FromIdentifier("primary", "MIT");
            var additional = new[] {
                Observed("invalid", "MIT OR (") with { ExpressionStart = 60 },
                Observed("empty", ""),
                Observed("none", "NONE"),
                Observed("noassertion", "NOASSERTION"),
                LicenseEvidence.Uninterpreted("material", "terms") with { Applicability = LicenseEvidenceApplicability.Applicable },
                Observed("unrelated", "AGPL-3.0-only") with { Applicability = LicenseEvidenceApplicability.NotApplicable },
                LicenseEvidence.FromExpression("unsure", "AGPL-3.0-only")
            };
            var result = ComplianceEngine.EvaluateEvidence(main, policy, additional);
            Assert.That(result.IsComplete, Is.True);
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(EvidenceApplicabilityUnknown));
            Assert.That(result.AdditionalEvidence.Select(item => item.Status), Is.EqualTo(new[] { LicenseEvidenceStatus.Evaluated,
                LicenseEvidenceStatus.Evaluated, LicenseEvidenceStatus.Evaluated, LicenseEvidenceStatus.Evaluated,
                LicenseEvidenceStatus.Uninterpreted, LicenseEvidenceStatus.NotApplicable, LicenseEvidenceStatus.ApplicabilityUnknown }));
            Assert.That(result.AdditionalEvidence.Skip(4).All(item => item.Evaluation is null), Is.True);
            var native = result.Causes.Single(cause => cause.Finding.Reason == InvalidSyntax);
            Assert.That(native.EvidenceKey, Is.EqualTo("invalid"));
            Assert.That(native.EvidenceIndex, Is.EqualTo(1));
            Assert.That(native.Finding.Diagnostics.Single().Span.Start, Is.LessThan(60));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == EvidenceUninterpreted), Is.EqualTo(5));
            var unavailable = LicenseEvidence.Unavailable("source") with { Applicability = LicenseEvidenceApplicability.Applicable };
            var partial = ComplianceEngine.EvaluateEvidence(main, policy, [.. additional, unavailable]);
            Assert.That(partial.EffectiveCause.Finding.Reason, Is.EqualTo(EvidenceSourceIncomplete));
            Assert.That(partial.EffectiveCause.EvidenceKey, Is.EqualTo("source"));
            Assert.That(partial.IsComplete, Is.False);
            Assert.That(partial.Coverage.IsEvaluationComplete, Is.True);
            Assert.That(partial.AdditionalEvidence[^1].Status, Is.EqualTo(LicenseEvidenceStatus.Unavailable));
        }
        [Test]
        public void KeepsAvailablePartnerAndDoesNotRetainRejectedPrimaryText() {
            var primary = LicenseEvidence.FromExpression("rejected-primary", new string('x', 500));
            var conclusion = LicenseEvidence.FromIdentifier("conclusion", "GPL-3.0-only");
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson), options: new() { Conclusion = conclusion },
                limits: new() { MaxLicenseEvidenceCharacters = 30 });
            Assert.That(result.Primary, Is.Null);
            Assert.That(result.BaseEvaluation, Is.Null);
            Assert.That(result.Conclusion, Is.Null);
            Assert.That(result.ConclusionSource!.Evaluation!.Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(result.EffectiveCause.EvidenceKey, Is.EqualTo("conclusion"));
            Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.EqualTo(Deny));
            Assert.That(result.EffectiveEvaluation.SourceText, Is.EqualTo(conclusion.Text));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            var limit = result.Causes.Single(cause => cause.Limit is not null);
            Assert.That(limit.EvidenceIndex, Is.Zero);
            Assert.That(limit.EvidenceKey, Is.Null);
            Assert.That(limit.Limit!.Kind, Is.EqualTo(LicenseEvidenceLimitKind.InputCharacters));
            Assert.That(result.Coverage.TotalCount, Is.EqualTo(2));
            Assert.That(result.Coverage.ProcessedCount, Is.EqualTo(1));
            Assert.That(result.Coverage.FirstSkippedIndex, Is.Zero);
        }
        [Test]
        public void PresenceRemainsDecisiveWhenItsProjectionDoesNotFit() {
            var result = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "AGPL-3.0-only OR MIT"),
                Fixtures.Policy(PolicyJson), limits: new() { MaxLicenseEvidenceProjectedCharacters = 2 });
            Assert.That(result.Primary!.Status, Is.EqualTo(LicenseEvidenceStatus.LimitExceeded));
            Assert.That(result.Primary.IsPresenceCheckComplete, Is.True);
            Assert.That(result.Primary.Evaluation, Is.Null);
            Assert.That(result.BaseEvaluation, Is.Null);
            Assert.That(result.EffectiveCause.ProhibitedTerm, Is.EqualTo("AGPL-3.0-only"));
            Assert.That((result.EffectiveCause.Finding.Span?.Start, result.EffectiveCause.Finding.Span?.Length), Is.EqualTo((0, 13)));
            Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.EqualTo(Deny));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(result.Coverage.IsComparisonComplete, Is.True);
            Assert.That(result.Causes.Single(cause => cause.Limit is not null).Limit!.Kind,
                Is.EqualTo(LicenseEvidenceLimitKind.ProjectedCharacters));
        }
        [Test]
        public void NativeLimitsAcrossAdditionalEvidenceDoNotEraseCompletedComparisonOrBaseActions() {
            var policy = Fixtures.Policy(PolicyJson.Replace("\"id\":\"evidence\"", "\"id\":\"evidence\",\"maxExpressionCharacters\":20"));
            var result = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromExpression("primary", "MIT OR OFL-1.1"), policy,
                [Observed("known", "MIT"), Observed("limited", new string('x', 22)), Observed("later", "Apache-2.0")]);
            Assert.That(result.BaseEvaluation!.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(result.EffectiveEvaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(result.EffectiveCause.EvidenceKey, Is.EqualTo("limited"));
            Assert.That(result.EffectiveCause.Limit, Is.Null);
            Assert.That(result.EffectiveCause.Finding.Diagnostics.Single().Limit, Is.Not.Null);
            Assert.That(result.AdditionalEvidence.Select(source => source.Status), Is.EqualTo(new[] { LicenseEvidenceStatus.Evaluated,
                LicenseEvidenceStatus.LimitExceeded, LicenseEvidenceStatus.Evaluated }));
            Assert.That(result.AdditionalEvidence[0].PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.AdditionalEvidence[2].PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.Coverage.IsEnumerationComplete, Is.True);
            Assert.That(result.Coverage.IsEvaluationComplete, Is.False);
            Assert.That(result.Coverage.IsComparisonComplete, Is.False);
            Assert.That(result.Coverage.FirstSkippedIndex, Is.Null);
        }
        [Test]
        public void CallRequiresSourcesAndAnOrdinalKeyPerAdmittedOccurrence() {
            var primary = LicenseEvidence.FromIdentifier("source", "MIT");
            var policy = Fixtures.Policy(PolicyJson);
            Assert.Throws<ArgumentNullException>(() => ComplianceEngine.EvaluateEvidence(null!, policy));
            Assert.Throws<ArgumentNullException>(() => ComplianceEngine.EvaluateEvidence(primary, null!));
            Assert.Throws<ArgumentNullException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, [null!]));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, [Observed("source", "MIT")]));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, options: new() { Conclusion = primary }));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, [Observed("observation", "MIT"), Observed("observation", "MIT")]));
            var result = ComplianceEngine.EvaluateEvidence(primary, policy, [Observed("Source", "MIT")]);
            Assert.That(result.AdditionalEvidence.Single().Evidence.Key, Is.EqualTo("Source"));
            Assert.That(result.EffectiveCause.Finding.Decision, Is.EqualTo(Allow));
        }
        [Test]
        public void FixedRolesAndDocumentOrSelectionScopeAreValidated() {
            var primary = LicenseEvidence.FromExpression("primary", "MIT OR Apache-2.0");
            var policy = Fixtures.Policy(PolicyJson);
            var pair = new LicenseEvidenceOptions { Conclusion = LicenseEvidence.FromIdentifier("conclusion", "MIT") };
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary with {
                Applicability = LicenseEvidenceApplicability.NotApplicable
            }, policy));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary with { Role = LicenseEvidenceRole.Observed }, policy, options: pair));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, context: new() { Document = "document" }));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, context: new() { SelectedBranch = "MIT" }));
            Assert.Throws<ArgumentException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, context: new() { OrSelections = new(primary.Text!, []) }));
        }
        [Test]
        public void CancellationFromTheFinalMoveNextReleasesThePublicEnumerator() {
            using(var cancel = new CancellationTokenSource()) {
                var policy = Fixtures.Policy(PolicyJson);
                var primary = LicenseEvidence.FromIdentifier("primary", "MIT");
                bool disposed = false;
                IEnumerable<LicenseEvidence> Additional() {
                    try {
                        yield return Observed("observation", "MIT");
                        cancel.Cancel();
                    }
                    finally { disposed = true; }
                }
                var error = Assert.Throws<OperationCanceledException>(() => ComplianceEngine.EvaluateEvidence(primary, policy, Additional(),
                    cancellationToken: cancel.Token));
                Assert.That(error!.CancellationToken, Is.EqualTo(cancel.Token));
                Assert.That(disposed, Is.True);
            }
        }
        static LicenseEvidence Observed(string key, string text) {
            return LicenseEvidence.FromExpression(key, text) with { Role = LicenseEvidenceRole.Observed, Applicability = LicenseEvidenceApplicability.Applicable };
        }
    }
}
