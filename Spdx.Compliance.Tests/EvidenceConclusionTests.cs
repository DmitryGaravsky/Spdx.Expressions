using System.Linq;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class EvidenceConclusionTests {
        const string PolicyJson = """
            {"schemaVersion":2,"id":"pair","allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"],
             "notices":[{"terms":["OFL-1.1"],"file":"NOTICE","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}
            """;
        [TestCase(ConclusionTrustMode.Audit, ConclusionAgreement.Unresolved, SourceConflict, ConclusionOriginalMatch.NotCompared)]
        [TestCase(ConclusionTrustMode.AcceptUniqueSelection, ConclusionAgreement.InferredSelection, ChoiceAllowed, ConclusionOriginalMatch.Equal)]
        public void ObservationCanAgreeWithAnAcceptedConclusion(ConclusionTrustMode mode, ConclusionAgreement agreement,
            ComplianceReason reason, ConclusionOriginalMatch match) {
            var policy = Fixtures.Policy(PolicyJson);
            var main = LicenseEvidence.FromExpression("primary", "MIT OR Apache-2.0");
            var conclusion = LicenseEvidence.FromExpression("conclusion", "MIT");
            var observed = LicenseEvidence.FromIdentifier("observed", "MIT") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable
            };
            var result = ComplianceEngine.EvaluateEvidence(main, policy, [observed], new() { Conclusion = conclusion, TrustMode = mode });
            var ordinary = ComplianceEngine.EvaluateConclusion(new("primary", SpdxExpressionParser.Parse(main.Text!).Expression!),
                new("conclusion", SpdxExpressionParser.Parse(conclusion.Text!).Expression!), policy, trustMode: mode);
            Assert.That(result.TrustMode, Is.EqualTo(mode));
            Assert.That(result.Conclusion!.Agreement, Is.EqualTo(agreement));
            Assert.That(result.ConclusionSource!.PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.BaseEvaluation, Is.SameAs(result.Conclusion.EffectiveEvaluation));
            Assert.That(result.BaseEvaluation!.Finding.Reason, Is.EqualTo(ordinary.EffectiveEvaluation.Finding.Reason));
            Assert.That(result.Primary!.Evaluation!.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.AdditionalEvidence.Single().PrimaryMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.AdditionalEvidence.Single().ConclusionMatch, Is.EqualTo(match));
            var declaration = observed with { Role = LicenseEvidenceRole.Declared };
            var stricter = ComplianceEngine.EvaluateEvidence(main, policy, [declaration], new() { Conclusion = conclusion, TrustMode = mode });
            Assert.That(stricter.AdditionalEvidence.Single().ConclusionMatch, Is.EqualTo(ConclusionOriginalMatch.NotCompared));
            Assert.That(stricter.EffectiveCause.Finding.Reason, Is.EqualTo(SourceConflict));
        }
        [TestCase(null, null, ConclusionOriginalMatch.ReferenceScopeUnverified, EvidenceUninterpreted)]
        [TestCase("one", "two", ConclusionOriginalMatch.ReferenceScopeUnverified, EvidenceUninterpreted)]
        [TestCase("one", "one", ConclusionOriginalMatch.Equal, ReferenceUnresolved)]
        public void AdditionalReferenceAgreementRequiresACommonAssertedDocument(string? left, string? right,
            ConclusionOriginalMatch match, ComplianceReason reason) {
            var primary = LicenseEvidence.FromExpression("primary", "LicenseRef-Local") with { Document = left };
            var observed = LicenseEvidence.FromExpression("observed", "LicenseRef-Local") with {
                Document = right,
                Applicability = LicenseEvidenceApplicability.Applicable
            };
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson), [observed]);
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.AdditionalEvidence.Single().PrimaryMatch, Is.EqualTo(match));
            Assert.That(result.Coverage.IsComparisonComplete, Is.True);
        }
        [TestCase("LicenseRef-Local", ConclusionOriginalMatch.Different, ConclusionRelationship.ReferenceScopeUnverified, EvidenceUninterpreted)]
        [TestCase("LicenseRef-Local OR MIT", ConclusionOriginalMatch.ReferenceScopeUnverified, ConclusionRelationship.Incompatible, SourceConflict)]
        public void ClassifiesTheSelectedRelationshipIndependentlyOfOriginalReferenceAgreement(string conclusionText,
            ConclusionOriginalMatch original, ConclusionRelationship relationship, ComplianceReason reason) {
            const string text = "LicenseRef-Local OR MIT";
            var primary = LicenseEvidence.FromExpression("primary", text) with { Document = "original" };
            var conclusion = LicenseEvidence.FromExpression("conclusion", conclusionText) with { Document = "different" };
            var selection = new ConclusionSelection("primary", new(text, [new(0, text.Length, 0)]));
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson),
                options: new() { Conclusion = conclusion, Selection = selection });
            Assert.That(result.Conclusion!.Comparison.OriginalMatch, Is.EqualTo(original));
            Assert.That(result.Conclusion.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That(result.BaseEvaluation!.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.EffectiveCause.EvidenceKey, Is.EqualTo("conclusion"));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == (reason == SourceConflict ? EvidenceUninterpreted : SourceConflict)),
                Is.Zero);
            Assert.That(result.EffectiveEvaluation.SourceKey, Is.EqualTo("conclusion"));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
        }
        [Test]
        public void RejectedSelectionDoesNotTurnUnverifiedOriginalReferenceScopeIntoConflict() {
            const string text = "LicenseRef-Local";
            var primary = LicenseEvidence.FromExpression("primary", text);
            var conclusion = LicenseEvidence.FromExpression("conclusion", text);
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson),
                options: new() { Conclusion = conclusion, Selection = new("incorrect", new(text, [])) });
            Assert.That(result.Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.SelectionRejected));
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(SelectionMismatch));
            Assert.That(result.Causes.Single(cause => cause.Finding.Reason == EvidenceUninterpreted).EvidenceKey, Is.EqualTo("conclusion"));
            Assert.That(result.Causes.Any(cause => cause.Finding.Reason == SourceConflict), Is.False);
        }
        [TestCase(0)]
        [TestCase(1)]
        public void PresenceRemainsIndependentWhileTheBaseFindingRetainsTheRecordedChoice(int index) {
            const string text = "AGPL-3.0-only OR MIT";
            var policy = Fixtures.Policy("""{"schemaVersion":2,"id":"presence","allow":["MIT"],"globalProhibitions":["AGPL-3.0-only"]}""");
            var primary = LicenseEvidence.FromExpression("primary", text);
            var selections = new OrSelectionSet(text, [new(0, text.Length, index)]);
            var result = ComplianceEngine.EvaluateEvidence(primary, policy, options: new() { Selection = new("primary", selections) });
            var ordinary = ComplianceEngine.Evaluate(text, policy, new() { OrSelections = selections });
            Assert.That(result.Primary!.Evaluation!.Finding.Children.Single().SelectedIndex, Is.Null);
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(result.BaseEvaluation!.Finding.Children.Single().SelectedIndex, Is.EqualTo(index));
            Assert.That(result.EffectiveEvaluation.Finding.Children.Single().SelectedIndex, Is.EqualTo(ordinary.Finding.Children.Single().SelectedIndex));
        }
        [TestCase("MIT", ConclusionOriginalMatch.Different, SourceConflict)]
        [TestCase("LicenseRef-Local", ConclusionOriginalMatch.ReferenceScopeUnverified, EvidenceUninterpreted)]
        public void KeepsKnownStructuralObstacleIfTheFullConclusionCannotBeProjected(string conclusionText,
            ConclusionOriginalMatch match, ComplianceReason reason) {
            var main = LicenseEvidence.FromExpression("primary", conclusionText == "MIT" ? "Apache-2.0" : "LicenseRef-Local");
            var conclusion = LicenseEvidence.FromExpression("conclusion", conclusionText);
            var result = ComplianceEngine.EvaluateEvidence(main, Fixtures.Policy(PolicyJson), options: new() { Conclusion = conclusion },
                limits: new() { MaxLicenseEvidenceWork = 16 });
            Assert.That(result.Conclusion, Is.Null);
            Assert.That(result.BaseEvaluation, Is.Null);
            Assert.That(result.Primary!.Evaluation, Is.Not.Null);
            Assert.That(result.ConclusionSource!.Evaluation, Is.Not.Null);
            Assert.That(result.ConclusionSource.PrimaryMatch, Is.EqualTo(match));
            Assert.That(result.Causes.Single(cause => cause.Finding.Reason == reason).EvidenceKey, Is.EqualTo("conclusion"));
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.EqualTo(Unknown));
        }
        [TestCase(false)]
        [TestCase(true)]
        public void UnverifiedSelectionDoesNotPromoteItsOrdinaryDeny(bool interrupted) {
            const string text = "MIT OR GPL-3.0-only";
            var primary = LicenseEvidence.FromExpression("primary", text);
            var conclusion = LicenseEvidence.FromIdentifier("conclusion", "MIT");
            var selection = new ConclusionSelection("primary", new(text, [new(0, text.Length, 1)]));
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson),
                options: new() { Conclusion = conclusion, Selection = selection },
                limits: interrupted ? new() { MaxLicenseEvidenceProjectedCharacters = 40 } : null);
            Assert.That(result.Primary!.Evaluation!.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(interrupted ? LimitExceeded : SourceConflict));
            Assert.That(result.EffectiveEvaluation.Finding.Decision, Is.EqualTo(interrupted ? Unknown : Review));
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
        }
        [TestCase(null)]
        [TestCase("NONE")]
        [TestCase("MIT OR (")]
        public void MandatoryDenyRetainsButSuppressesBaseActionsWhenDesignatedConclusionCannotBeInterpreted(string? text) {
            var primary = LicenseEvidence.FromExpression("primary", "GPL-3.0-only AND OFL-1.1");
            var conclusion = LicenseEvidence.FromExpression("conclusion", text);
            var policy = Fixtures.Policy(PolicyJson);
            var result = ComplianceEngine.EvaluateEvidence(primary, policy, options: new() { Conclusion = conclusion });
            Assert.That(result.Primary!.Evaluation!.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
            Assert.That(result.BaseEvaluation!.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(result.BaseEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(result.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(result.Causes.Single(cause => cause.Finding.Reason == EvidenceUninterpreted).EvidenceKey, Is.EqualTo("conclusion"));
        }
        [TestCase("MIT", SelectionMismatch)]
        [TestCase("", FieldEmpty)]
        public void EqualPriorityInvalidFindingsPreferThePrimaryPositionAndField(string text, ComplianceReason preferred) {
            var primary = LicenseEvidence.FromExpression("primary", text);
            var conclusion = LicenseEvidence.FromExpression("conclusion", "MIT OR (");
            var result = ComplianceEngine.EvaluateEvidence(primary, Fixtures.Policy(PolicyJson),
                options: new() { Conclusion = conclusion, Selection = new("incorrect", new(text, [])) });
            Assert.That(result.EffectiveCause.Finding.Reason, Is.EqualTo(preferred));
            Assert.That(result.EffectiveCause.EvidenceIndex, Is.Zero);
            Assert.That(result.Causes.Single(cause => cause.Finding.Reason == InvalidSyntax).EvidenceIndex, Is.EqualTo(1));
            Assert.That(result.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(1));
        }
        [Test]
        public void RejectedAndEmptySelectionsHaveOneCausePerPolicyFact() {
            var policy = Fixtures.Policy(PolicyJson);
            const string text = "GPL-3.0-only AND OFL-1.1";
            var primary = LicenseEvidence.FromExpression("primary", text);
            var rejected = ComplianceEngine.EvaluateEvidence(primary, policy,
                options: new() { Selection = new("incorrect", new(text, [])) });
            Assert.That(rejected.BaseEvaluation!.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(rejected.BaseEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(rejected.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(1));
            var empty = ComplianceEngine.EvaluateEvidence(primary, policy,
                options: new() { Selection = new("primary", new(text, [])) });
            Assert.That(empty.Causes.Count(cause => cause.Finding.Reason == AndDenied), Is.EqualTo(1));
            Assert.That(empty.BaseEvaluation!.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
            var paired = ComplianceEngine.EvaluateEvidence(LicenseEvidence.FromIdentifier("primary", "MIT"), policy, options: new() {
                Conclusion = LicenseEvidence.FromIdentifier("conclusion", "MIT"),
                Selection = new("incorrect", new("MIT", []))
            });
            Assert.That(paired.EffectiveCause.Finding.Reason, Is.EqualTo(SelectionMismatch));
            Assert.That(paired.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(1));
        }
    }
}
