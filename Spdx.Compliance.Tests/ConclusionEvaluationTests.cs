using System;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceActionKind;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;
using static Spdx.Compliance.ConclusionRelationship;
using static Spdx.Compliance.ConclusionTrustMode;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ConclusionEvaluationTests {
        const string Declared = "MIT OR GPL-3.0-only";
        [Test]
        public void KeepsAuditAndAcceptanceIndependentOfStrictPresence() {
            var declaration = Source("declared", " \r\n(MIT OR GPL-3.0-only) \r\n");
            var conclusion = Source("concluded", "mit");
            var policy = Fixtures.Policy();
            var audit = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
            Assert.That(audit.Comparison.Relationship, Is.EqualTo(UniqueSelection));
            Assert.That(audit.Agreement, Is.EqualTo(ConclusionAgreement.Unresolved));
            Assert.That(audit.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(audit.DeclarationEvaluation.Finding.Decision, Is.EqualTo(Conditional));
            Assert.That(audit.DeclarationEvaluation.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(RecordChoice));
            Assert.That(audit.ReplayEvaluation!.Finding.Decision, Is.EqualTo(Allow));
            AssertNoActions(audit);
            var accepted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, trustMode: AcceptUniqueSelection);
            Assert.That(accepted.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(accepted.EffectiveFinding.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            Assert.That(accepted.EffectiveFinding.Source, Is.SameAs(declaration));
            Assert.That(accepted.IsComplete, Is.True);
            AssertNoActions(accepted);
            var strict = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Profile = "ban" }, AcceptUniqueSelection);
            Assert.That(strict.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(strict.EffectiveFinding.Finding.Decision, Is.EqualTo(Deny));
            Assert.That(strict.EffectiveFinding.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(strict.EffectiveFinding.Finding.Span!.Value.Start, Is.EqualTo(11));
            Assert.That(strict.EffectiveFinding.Finding.Span!.Value.Length, Is.EqualTo(12));
            Assert.That(strict.EffectiveFinding.ProhibitedTerm, Is.EqualTo("GPL-3.0-only"));
            Assert.That(strict.ReplayEvaluation!.Finding.Children.Single().Decision, Is.EqualTo(Allow));
            AssertNoActions(strict);
        }
        [Test]
        public void PreservesConcludedDenialAndDoesNotConvertIncompatibleEvidenceIntoAChoice() {
            var declaration = Source("declared", Declared);
            var policy = Fixtures.Policy();
            var denied = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "GPL-3.0-only"), policy);
            Assert.That(denied.Comparison.Relationship, Is.EqualTo(UniqueSelection));
            Assert.That(denied.EffectiveFinding.Source.Key, Is.EqualTo("concluded"));
            Assert.That(denied.EffectiveFinding.Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(denied.ReplayEvaluation!.Finding.Reason, Is.EqualTo(ChoiceDenied));
            Assert.That(denied.Causes.Any(c => c.Finding.Reason == SourceConflict), Is.True);
            var incompatible = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "ISC"), policy, trustMode: AcceptUniqueSelection);
            Assert.That(incompatible.Comparison.Relationship, Is.EqualTo(Incompatible));
            Assert.That(incompatible.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(incompatible.ReplayEvaluation, Is.Null);
            var differentDenied = ComplianceEngine.EvaluateConclusion(Source("declared", "MIT"), Source("concluded", "GPL-3.0-only"), policy);
            Assert.That(differentDenied.EffectiveFinding.Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(differentDenied.Comparison.Relationship, Is.EqualTo(Incompatible));
        }
        [TestCase(0, 0)]
        [TestCase(1, 7)]
        public void HistoricalDuplicatesNeedAnExactOccurrence(int index, int offset) {
            const string text = "MIT OR MIT";
            var declaration = Source("declared", text);
            var conclusion = Source("concluded", "MIT");
            var policy = Fixtures.Policy();
            var ambiguous = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, trustMode: AcceptUniqueSelection);
            Assert.That(ambiguous.Comparison.Relationship, Is.EqualTo(AmbiguousSelection));
            Assert.That(ambiguous.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(ambiguous.IsComplete, Is.True);
            Assert.That(ambiguous.ReplayEvaluation, Is.Null);
            var batch = Selection("declared", text, new OrSelection(0, 10, index));
            var bound = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, selection: batch);
            Assert.That(bound.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(bound.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(bound.DeclarationEvaluation.Finding.SelectedIndex, Is.EqualTo(index));
            Assert.That(bound.Comparison.Residual!.Root.Original.Span.Start, Is.EqualTo(offset));
        }
        [Test]
        public void PartialReplayKeepsTheOriginalRemainingChoiceAndBlocksDroppingAMandatoryTerm() {
            const string text = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR ISC)";
            var declaration = Source("declared", text);
            var compound = Source("concluded", "MIT AND (Apache-2.0 OR ISC)");
            var policy = Fixtures.Policy();
            var unresolved = ComplianceEngine.EvaluateConclusion(declaration, compound, policy, trustMode: AcceptUniqueSelection);
            Assert.That(unresolved.Comparison.Relationship, Is.EqualTo(SelectionRequired));
            Assert.That(unresolved.EffectiveFinding.Finding.Decision, Is.EqualTo(Review));
            var batch = Selection("declared", text, new OrSelection(1, 19, 0));
            var partial = ComplianceEngine.EvaluateConclusion(declaration, compound, policy, selection: batch);
            Assert.That(partial.EffectiveFinding.Finding.Decision, Is.EqualTo(Conditional));
            var remaining = partial.GetActionSummary().CurrentActions.Single();
            Assert.That(remaining.Kind, Is.EqualTo(RecordChoice));
            Assert.That(remaining.Span!.Value.Start, Is.EqualTo(27));
            var dropped = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "MIT"), policy, selection: batch);
            Assert.That(dropped.Comparison.Relationship, Is.EqualTo(Incompatible));
            AssertNoActions(dropped);
            var strict = ComplianceEngine.EvaluateConclusion(declaration, compound, policy, new() { Profile = "ban" }, selection: batch);
            Assert.That(strict.EffectiveFinding.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(strict.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            AssertNoActions(strict);
        }
        [Test]
        public void CompoundReplayAndEqualOriginalsHandleChoicesIndependently() {
            const string text = "(MIT OR GPL-3.0-only) AND Apache-2.0";
            var declaration = Source("declared", text);
            var original = Source("concluded", "((mit OR GPL-3.0-only) AND (Apache-2.0))");
            var policy = Fixtures.Policy();
            var equal = ComplianceEngine.EvaluateConclusion(declaration, original, policy);
            Assert.That(equal.Agreement, Is.EqualTo(ConclusionAgreement.OriginalExpressions));
            Assert.That(equal.GetActionSummary().CurrentActions.Single().Span!.Value.Start, Is.EqualTo(1));
            var batch = Selection("declared", text, new OrSelection(1, 19, 0));
            var residual = Source("concluded", "MIT AND Apache-2.0");
            var selected = ComplianceEngine.EvaluateConclusion(declaration, residual, policy, selection: batch);
            Assert.That(selected.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(selected.Comparison.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            var mismatch = ComplianceEngine.EvaluateConclusion(declaration, original, policy, selection: batch);
            Assert.That(mismatch.Comparison.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
            Assert.That(mismatch.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            AssertNoActions(mismatch);
        }
        [Test]
        public void ExactPairCanBeProvedAndAllowedWhileTheBaseRemainsSubjectToPresence() {
            var declaration = Source("declared", "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT");
            var conclusion = Source("concluded", "(gpl-2.0-only WITH classpath-exception-2.0)");
            var policy = Fixtures.Policy();
            var accepted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, trustMode: AcceptUniqueSelection);
            Assert.That(accepted.EffectiveFinding.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            var strictPolicy = Fixtures.Policy("""
                {"schemaVersion":1,"id":"pair","allow":["MIT"],
                 "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],"profiles":{"default":["GPL-2.0-only"]}}
                """);
            var strict = ComplianceEngine.EvaluateConclusion(declaration, conclusion, strictPolicy, trustMode: AcceptUniqueSelection);
            Assert.That(strict.EffectiveFinding.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(strict.EffectiveFinding.Finding.Operand, Is.EqualTo("GPL-2.0-only"));
            Assert.That(strict.Causes.Where(c => c.Finding.Reason == ProhibitedPresence).Select(c => c.Finding.Span!.Value.Start),
                Is.EqualTo(new[] { 0, 1 }));
        }
        [Test]
        public void NoticeActionsUseTheActiveDeclarationAndTheActualDelivery() {
            const string text = "(OFL-1.1 OR MIT)";
            var declaration = Source("declared", text);
            var conclusion = Source("concluded", "OFL-1.1");
            var policy = Fixtures.Policy();
            var audit = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
            AssertNoActions(audit);
            Assert.That(audit.ReplayEvaluation!.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(VerifyNotice));
            var pending = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, trustMode: AcceptUniqueSelection);
            var notice = pending.GetActionSummary().CurrentActions.Single();
            Assert.That(notice.Kind, Is.EqualTo(VerifyNotice));
            Assert.That(notice.Span!.Value.Start, Is.EqualTo(1));
            Assert.That(pending.GetActionSummary().BranchConditions, Is.Empty);
            var inventory = new NoticeDelivery("matching", true, [new("notes/NOTICE", Fixtures.NoticeDigest)]);
            var matches = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Delivery = inventory }, AcceptUniqueSelection);
            Assert.That(matches.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            AssertNoActions(matches);
            var wrong = new NoticeDelivery("wrong", true, [new("notes/NOTICE", Fixtures.DefinitionDigest)]);
            var denied = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Delivery = wrong }, AcceptUniqueSelection);
            Assert.That(denied.EffectiveFinding.Finding.Decision, Is.EqualTo(Deny));
            Assert.That(denied.ConcludedEvaluation.Finding.Reason, Is.EqualTo(NoticeMismatch));
            var mit = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "MIT"), policy, trustMode: AcceptUniqueSelection);
            Assert.That(mit.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(mit.ReplayEvaluation!.Finding.Children.Single().Children[0].Reason, Is.EqualTo(NoticeUnverified));
            AssertNoActions(mit);
        }
        [Test]
        public void UsesSeparateReferenceScopesEvenWhenBothDefinitionsAreAvailable() {
            var declaration = Source("declared", "MIT OR LicenseRef-Example", "A");
            var policy = Fixtures.Policy();
            var evidence = new ComplianceReferenceEvidence(["A", "B"], [
                new("A", "Example", "approved\n"u8), new("B", "Example", "approved\n"u8)
            ], []);
            var context = new ComplianceContext { Document = "A", References = evidence };
            var separate = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "LicenseRef-Example", "B"),
                policy, context, AcceptUniqueSelection);
            Assert.That(separate.Comparison.Relationship, Is.EqualTo(ReferenceScopeUnverified));
            Assert.That(separate.ConcludedEvaluation.Finding.Reference!.SourceDocument, Is.EqualTo("B"));
            Assert.That(separate.ConcludedEvaluation.Finding.Reference.Approved, Is.False);
            Assert.That(separate.EffectiveFinding.Finding.Reason, Is.EqualTo(SourceConflict));
            var shared = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "LicenseRef-Example", "A"),
                policy, context, AcceptUniqueSelection);
            Assert.That(shared.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            var unspecified = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", "LicenseRef-Example"),
                policy, context, AcceptUniqueSelection);
            Assert.That(unspecified.Comparison.Relationship, Is.EqualTo(ReferenceScopeUnverified));
            Assert.That(unspecified.ConcludedEvaluation.Finding.Reference!.SourceDocument, Is.Null);
        }
        [TestCase("GPL-3.0-only", UniqueSelection, ChoiceAllowed)]
        [TestCase("Other", Incompatible, SourceConflict)]
        public void ReferenceResolutionDoesNotTurnDefinitionTextIntoPresenceOrAliasesIntoProof(string concludedAlias,
            ConclusionRelationship relationship, ComplianceReason reason) {
            const string license = "LicenseRef-GPL-3.0-only";
            var definition = "GPL-3.0-only\n"u8;
            string digest = Convert.ToHexStringLower(SHA256.HashData(definition));
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"reference-evidence","allow":["MIT"],"globalProhibitions":["GPL-3.0-only"],
                 "referenceApprovals":[{"document":"Target","id":"LicenseRef-GPL-3.0-only","sha256":"{{digest}}"}]}
                """);
            var references = new ComplianceReferenceEvidence(["Source", "Target"], [new("Target", "GPL-3.0-only", definition)],
                [new("Source", "GPL-3.0-only", "Target"), new("Source", "Other", "Target")]);
            var declaration = Source("declared", "MIT OR DocumentRef-GPL-3.0-only:LicenseRef-GPL-3.0-only", "Source");
            var conclusion = Source("concluded", $"DocumentRef-{concludedAlias}:{license}", "Source");
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { References = references },
                AcceptUniqueSelection);
            Assert.That(result.DeclarationEvaluation.Finding.Children[1].Reason, Is.EqualTo(ReferenceApproved));
            Assert.That(result.ConcludedEvaluation.Finding.Reason, Is.EqualTo(ReferenceApproved));
            Assert.That(result.ConcludedEvaluation.Finding.Reference, Is.EqualTo(new ReferenceFinding(
                "Source", "Target", license, SpdxReferenceResolutionStatus.Resolved, digest, true)));
            Assert.That(result.Causes.Select(cause => cause.Finding.Reason), Does.Not.Contain(ProhibitedPresence));
            Assert.That(result.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(reason));
        }
        [Test]
        public void PreservesEveryPresenceHitAndIndependentSelectionAndConflictCauses() {
            const string left = "GPL-3.0-only OR GPL-3.0-only";
            const string right = "MIT OR GPL-3.0-only+";
            var policy = Fixtures.Policy("""
                {"schemaVersion":1,"id":"plus","allow":["MIT"],"profiles":{"default":["GPL-3.0-only","GPL-3.0-only+"]}}
                """);
            var declaration = Source("declared", left);
            var selection = Selection("declared", left, new OrSelection(0, 1, 0));
            var result = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", right), policy, selection: selection);
            Assert.That(result.Comparison.Relationship, Is.EqualTo(SelectionRejected));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(result.EffectiveFinding.Source, Is.SameAs(declaration));
            var hits = result.Causes.Where(c => c.Finding.Reason == ProhibitedPresence).ToArray();
            Assert.That(hits.Select(c => c.Source.Key), Is.EqualTo(new[] { "declared", "declared", "concluded", "concluded" }));
            Assert.That(hits.Select(c => c.Finding.Span!.Value.Start), Is.EqualTo(new[] { 0, 16, 7, 7 }));
            Assert.That(hits.Select(c => c.ProhibitedTerm), Is.EqualTo(new[] { "GPL-3.0-only", "GPL-3.0-only", "GPL-3.0-only", "GPL-3.0-only+" }));
            Assert.That(result.Causes.Any(c => c.Finding.Reason == SelectionMismatch), Is.True);
            Assert.That(result.Causes.Any(c => c.Finding.Reason == SourceConflict), Is.True);
            AssertNoActions(result);
        }
        [Test]
        public void KnownPresenceAndOrdinaryDenialSurviveAnExhaustedSibling() {
            var large = Source("declared", new string(' ', 198) + Declared);
            var banned = Source("concluded", "GPL-3.0-only");
            var policy = Fixtures.Policy();
            var strict = ComplianceEngine.EvaluateConclusion(large, banned, policy, new() { Profile = "ban" });
            Assert.That(strict.IsComplete, Is.False);
            Assert.That(strict.Comparison.Relationship, Is.EqualTo(NotCompared));
            Assert.That(strict.EffectiveFinding.Source, Is.SameAs(banned));
            Assert.That(strict.EffectiveFinding.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(strict.DeclarationEvaluation.Finding.Diagnostics.Single().Limit!.Observed, Is.EqualTo(217));
            AssertNoActions(strict);
            var ordinary = ComplianceEngine.EvaluateConclusion(large, banned, policy);
            Assert.That(ordinary.EffectiveFinding.Finding.Reason, Is.EqualTo(ListedDeny));
            Assert.That(ordinary.IsComplete, Is.False);
            var exceeded = ComplianceEngine.EvaluateConclusion(large, Source("concluded", "MIT"), policy);
            Assert.That(exceeded.EffectiveFinding.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(exceeded.GetActionSummary().CurrentActions, Is.Empty);
            var stale = Selection("another occurrence", large.Expression.SourceText);
            var invalid = ComplianceEngine.EvaluateConclusion(large, Source("concluded", "MIT"), policy, selection: stale);
            Assert.That(invalid.EffectiveFinding.Finding.Reason, Is.EqualTo(SelectionMismatch));
            Assert.That(invalid.Causes.Any(c => c.Finding.Reason == LimitExceeded), Is.True);
        }
        [TestCase(200, ExplicitSelection, AndDenied)]
        [TestCase(201, NotCompared, LimitExceeded)]
        public void AChoiceOnAnAdmittedDeclarationRetainsItsEvidenceWhenTheConclusionIsOverTheLimit(int length,
            ConclusionRelationship relationship, ComplianceReason reason) {
            const string text = "(MIT OR GPL-3.0-only) AND OFL-1.1";
            var declaration = Source("declared", text);
            var conclusion = Source("concluded", "GPL-3.0-only AND OFL-1.1".PadRight(length));
            var batch = Selection("declared", text, new OrSelection(1, 19, 1));
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, Fixtures.Policy(), selection: batch);
            Assert.That(result.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That(result.Comparison.SuppliedSelection, Is.SameAs(batch));
            Assert.That(result.Comparison.Residual!.FormatResidual(), Is.EqualTo("(GPL-3.0-only) AND OFL-1.1"));
            Assert.That(result.DeclarationEvaluation.Finding.Children[0].Children[0].Reason, Is.EqualTo(ChoiceDenied));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(reason));
            bool complete = length == 200;
            Assert.That(result.IsComplete, Is.EqualTo(complete));
            Assert.That(result.EffectiveFinding.Source, Is.SameAs(complete ? declaration : conclusion));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.EqualTo(!complete));
            if(complete) {
                var action = result.GetActionSummary().CurrentActions.Single();
                Assert.That((action.Kind, action.Span?.Start, action.Span?.Length), Is.EqualTo((VerifyNotice, 26, 7)));
                Assert.That(result.EffectiveEvaluation.ActionSourceKey, Is.EqualTo("declared"));
                return;
            }
            var diagnostic = result.ConcludedEvaluation.Finding.Diagnostics.Single().Limit!;
            Assert.That((diagnostic.Kind, diagnostic.Limit, diagnostic.Observed), Is.EqualTo((SpdxParseLimitKind.InputLength, 200, 201)));
            Assert.That(result.Causes.Select(cause => (cause.Source.Key, cause.Finding.Reason)), Is.EqualTo(new[] {
                ("declared", AndDenied), ("concluded", LimitExceeded), ("declared", AndConditional)
            }));
            AssertNoActions(result);
        }
        [Test]
        public void KeepsMandatoryActionsBesideOrdinaryDenialUnlessBindingIsRejected() {
            var declaration = Source("declared", "GPL-3.0-only AND OFL-1.1");
            var conclusion = Source("concluded", declaration.Expression.SourceText);
            var policy = Fixtures.Policy();
            var denied = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
            Assert.That(denied.EffectiveFinding.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(denied.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(VerifyNotice));
            Assert.That(denied.GetActionSummary().CurrentActions.Single().Span!.Value.Start, Is.EqualTo(17));
            var stale = Selection("foreign", declaration.Expression.SourceText);
            var rejected = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, selection: stale);
            Assert.That(rejected.EffectiveFinding.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(rejected.Causes.Any(c => c.Finding.Reason == SelectionMismatch), Is.True);
            AssertNoActions(rejected);
        }
        [TestCase(Audit, UniqueSelection, ConclusionAgreement.Unresolved, SourceConflict)]
        [TestCase(AcceptUniqueSelection, UniqueSelection, ConclusionAgreement.InferredSelection, ProfileUnconfigured)]
        [TestCase(AcceptUniqueSelection, SelectionRejected, ConclusionAgreement.Unresolved, SelectionMismatch)]
        [TestCase(AcceptUniqueSelection, Incompatible, ConclusionAgreement.Unresolved, SourceConflict)]
        [TestCase(AcceptUniqueSelection, ExplicitSelection, ConclusionAgreement.SuppliedSelection, ProfileUnconfigured)]
        public void RecordsTheMissingProfileOncePerSourceAcrossReplayOutcomes(ConclusionTrustMode trust,
            ConclusionRelationship relationship, ConclusionAgreement agreement, ComplianceReason reason) {
            var declaration = Source("declared", Declared);
            var conclusion = Source("concluded", "MIT");
            var selection = relationship switch {
                SelectionRejected => Selection("other occurrence", Declared),
                Incompatible => Selection("declared", Declared, new OrSelection(0, 19, 1)),
                ExplicitSelection => Selection("declared", Declared, new OrSelection(0, 19, 0)),
                _ => null
            };
            var context = new ComplianceContext { Profile = "unknown" };
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, Fixtures.Policy(), context, trust, selection);
            Assert.That(result.IsComplete, Is.True);
            Assert.That(result.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That(result.Agreement, Is.EqualTo(agreement));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.Causes.Where(cause => cause.Finding.Reason == ProfileUnconfigured).Select(cause => cause.Source),
                Is.EqualTo(new[] { declaration, conclusion }));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch),
                Is.EqualTo(relationship == SelectionRejected ? 1 : 0));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == SourceConflict),
                Is.EqualTo(agreement == ConclusionAgreement.Unresolved ? 1 : 0));
            Assert.That(result.ReplayEvaluation?.Finding.Reason, Is.EqualTo(relationship == UniqueSelection ? ProfileUnconfigured : null));
            var occurrence = result.ToOccurrence("pair");
            Assert.That(occurrence.Conclusion, Is.SameAs(result));
            Assert.That(occurrence.Evaluation.Finding.Reason, Is.EqualTo(reason));
            AssertNoActions(result);
        }
        [Test]
        public void KeepsTheMissingProfileAndAdmissionLimitsAsSeparateFacts([Values] bool reject, [Values] bool bothUnavailable) {
            var declaration = Source("declared", new string(' ', 200) + Declared);
            var conclusion = Source("concluded", bothUnavailable ? new string(' ', 200) + "MIT" : "MIT");
            var selection = Selection(reject ? "other occurrence" : "declared", declaration.Expression.SourceText, new OrSelection(200, 19, 0));
            var context = new ComplianceContext { Profile = "unknown" };
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, Fixtures.Policy(), context, selection: selection);
            Assert.That(result.IsComplete, Is.False);
            Assert.That(result.Comparison.Relationship, Is.EqualTo(reject ? SelectionRejected : NotCompared));
            Assert.That(result.EffectiveFinding.Finding.Reason, Is.EqualTo(reject ? SelectionMismatch : LimitExceeded));
            Assert.That(result.Causes.Where(cause => cause.Finding.Reason == ProfileUnconfigured).Select(cause => cause.Source),
                Is.EqualTo(bothUnavailable ? new[] { declaration } : new[] { conclusion, declaration }));
            var limits = result.Causes.Where(cause => cause.Finding.Reason == LimitExceeded)
                .Select(cause => (cause.Source, cause.Finding.Diagnostics.Single().Limit!.Observed));
            Assert.That(limits, Is.EqualTo(bothUnavailable ? new[] { (declaration, 219), (conclusion, 203) } : new[] { (declaration, 219) }));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(reject ? 1 : 0));
            AssertNoActions(result);
        }
        [Test]
        public void KeepsDifferentReplayTreesWithTheSameSourceAndRootReason() {
            const string text = "(MIT OR Apache-2.0) AND Synthetic-Unknown-Id";
            var declaration = Source("declared", text);
            var conclusion = Source("concluded", "MIT");
            var selection = Selection("declared", text, new OrSelection(1, 17, 0));
            var result = ComplianceEngine.EvaluateConclusion(declaration, conclusion, Fixtures.Policy(), selection: selection);
            Assert.That(result.Comparison.Relationship, Is.EqualTo(Incompatible));
            var declarationTrees = result.Causes.Where(cause => cause.Source == declaration).Select(cause => cause.Finding).ToArray();
            Assert.That(declarationTrees.Select(finding => finding.Reason), Is.EqualTo(new[] { AndUnresolved, AndUnresolved }));
            Assert.That(declarationTrees.Select(finding => finding.Children[0].Children[0].Reason),
                Is.EqualTo(new[] { ChoiceAllowed, ChoiceRequired }));
            AssertNoActions(result);
        }
        [Test]
        public void HonorsLegacyDeclarationChoicesAndRejectsMixedInputs() {
            var declaration = Source("declared", Declared);
            var conclusion = Source("concluded", "MIT");
            var policy = Fixtures.Policy();
            var legacy = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { SelectedBranch = "MIT" });
            Assert.That(legacy.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(legacy.EffectiveFinding.Finding.Decision, Is.EqualTo(Allow));
            var batch = Selection("declared", Declared, new OrSelection(0, 19, 0));
            var context = new ComplianceContext { SelectedBranch = "MIT" };
            var mixed = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, context, selection: batch);
            Assert.That(mixed.EffectiveFinding.Finding.Reason, Is.EqualTo(SelectionMismatch));
            AssertNoActions(mixed);
            using(var cancel = new CancellationTokenSource()) {
                cancel.Cancel();
                var error = Assert.Throws<OperationCanceledException>(() =>
                    ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, cancellationToken: cancel.Token));
                Assert.That(error!.CancellationToken, Is.EqualTo(cancel.Token));
                Assert.Throws<OperationCanceledException>(() => legacy.GetActionSummary(cancel.Token));
            }
        }
        static void AssertNoActions(ConclusionEvaluation evaluation) {
            var actions = evaluation.GetActionSummary();
            Assert.That(actions.CurrentActions, Is.Empty);
            Assert.That(actions.BranchConditions, Is.Empty);
        }
    }
}
