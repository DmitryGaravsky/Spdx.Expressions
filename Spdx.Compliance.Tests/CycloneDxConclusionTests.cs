using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class CycloneDxConclusionTests {
        const string Primary = "/components/0/licenses/0/license/id";
        const string Observed = "/components/0/evidence/licenses/0/expression";
        const string Declaration = "MIT OR GPL-3.0-only";
        const string FailedCorrection = """
            ,"properties":[{"name":"example.correction.id","value":"synthetic"}]
            """;
        [TestCase("NOASSERTION", 1)]
        [TestCase("NOASSERTION", 3)]
        [TestCase("NONE", 1)]
        [TestCase("NONE", 3)]
        public void KnownNonExpressionCannotMakeAnObservationTheReplayTarget(string primary, int entryLimit) {
            string extra = entryLimit == 1 ? "," + Expression(Declaration, "declared") : "";
            string json = Document(Pair(Expression(primary, "concluded"), Declaration, extra));
            var choice = new ConclusionSelection(Observed, new OrSelectionSet(Declaration, [new(0, 19, 0)]));
            var report = Analyze(json, options: new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection },
                limits: new() { MaxLicenseEvidenceEntries = entryLimit }, occurrenceOptions: _ => new() { Selection = choice });
            Assert.That(report.IsComplete, Is.EqualTo(entryLimit > 1));
            Assert.That(report.Evidence[0].Conclusion, Is.Null);
            Assert.That(report.Evidence[0].EffectiveCause.Finding.Reason, Is.EqualTo(SelectionMismatch));
        }
        [Test]
        public void MixedChoicesRetainTheActualDeclaredFindingWithoutInventingALimit() {
            using(var document = Fixtures.Json(Document(Pair(Id("MIT"), Declaration)))) {
                var choice = new ConclusionSelection(Observed, new OrSelectionSet(Declaration, [new(0, 19, 0)]));
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, Policy(),
                    options: new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection },
                    contextForComponent: _ => new() { SelectedBranch = "MIT" },
                    optionsForComponent: _ => new() { Selection = choice });
                Assert.That(report.IsComplete, Is.True);
                Assert.That(report.Report.EvidenceLimits, Is.Empty);
                var cause = report.Evidence[0].EffectiveCause;
                Assert.That(cause.Pointer, Is.EqualTo(Observed));
                Assert.That(cause.Finding.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(cause.Finding.Children.Single().Reason, Is.EqualTo(ChoiceRequired));
                Assert.That(cause.Finding.Children.Single().Operand, Is.EqualTo(Declaration));
            }
        }
        [TestCase(1, "", false, "default", SourceConflict)]
        [TestCase(1, "", false, "strict", SourceConflict)]
        [TestCase(2, "", false, "strict", SourceConflict)]
        [TestCase(2, "," + "\"verifyConclusions\":false", false, "strict", SourceConflict)]
        [TestCase(2, "," + "\"verifyConclusions\":true", true, "default", ChoiceAllowed)]
        [TestCase(2, "," + "\"verifyConclusions\":true", true, "strict", ProhibitedPresence)]
        public void AnalyzeHonorsTheSchemaPresetWithoutChangingItsSignature(int schema, string option, bool enabled, string profile,
            ComplianceReason reason) {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":{{schema}},"id":"choices","allow":["MIT"],"deny":["GPL-3.0-only"],
                 "profiles":{"strict":["GPL-3.0-only"]}{{option}}}
                """);
            using(var stream = Fixtures.Json(Document(Pair(Id("MIT"), Declaration)))) {
                var report = CycloneDxComplianceAnalyzer.Analyze(stream, policy, new() { Profile = profile });
                Assert.That(policy.VerifyConclusions, Is.EqualTo(enabled));
                Assert.That(report.IsComplete, Is.True);
                var evaluation = report.Findings[0].Evaluation;
                Assert.That(evaluation.Finding.Reason, Is.EqualTo(reason));
                Assert.That(evaluation.SourceText, Is.EqualTo(enabled ? Declaration : "MIT"));
                Assert.That(evaluation.GetActionSummary().CurrentActions, Is.Empty);
                if(reason == SourceConflict) {
                    Assert.That(evaluation.Finding.ConflictingObservations, Is.EqualTo(new[] { Declaration }));
                    Assert.That(evaluation.Finding.Children.Single().Reason, Is.EqualTo(ListedAllow));
                }
                Assert.That(report.Findings[0].Declaration[0].GetProperty("license").GetProperty("id").GetString(), Is.EqualTo("MIT"));
                Assert.That(stream.CanRead, Is.True);
            }
        }
        [TestCase(1, "true")]
        [TestCase(1, "false")]
        [TestCase(1, "null")]
        [TestCase(2, "null")]
        [TestCase(2, "\"true\"")]
        [TestCase(2, "1")]
        public void RequiresABooleanFlagOnlyInSchemaTwo(int schema, string value) {
            var json = $$"""{"schemaVersion":{{schema}},"id":"test","verifyConclusions":{{value}}}""";
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(json));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [TestCase(CycloneDxConclusionMode.Legacy, false, "ban", SourceConflict, null)]
        [TestCase(CycloneDxConclusionMode.Legacy, true, "ban", ProhibitedPresence, null)]
        [TestCase(CycloneDxConclusionMode.Audit, false, "ban", ProhibitedPresence, ConclusionAgreement.Unresolved)]
        [TestCase(CycloneDxConclusionMode.Audit, true, "ban", ProhibitedPresence, ConclusionAgreement.Unresolved)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, false, "ban", ProhibitedPresence, ConclusionAgreement.InferredSelection)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, true, "ban", ProhibitedPresence, ConclusionAgreement.InferredSelection)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, true, "default", ChoiceAllowed, ConclusionAgreement.InferredSelection)]
        public void KeepsInterpretationAndAllEvidencePresenceIndependent(CycloneDxConclusionMode mode, bool presence, string profile,
            ComplianceReason reason, ConclusionAgreement? agreement) {
            const string original = "\r\n(MiT OR GPL-3.0-only)\r\n";
            string json = Document(Pair(Id("MIT"), original));
            var result = Analyze(json, options: new() { ConclusionMode = mode, CheckAllEvidencePresence = presence },
                context: new() { Profile = profile });
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(reason));
            Assert.That(result.IsComplete, Is.True);
            var evidence = result.Evidence[0];
            Assert.That(evidence.Conclusion?.Agreement, Is.EqualTo(agreement));
            Assert.That(evidence.Sources[0].Pointer, Is.EqualTo(Primary));
            Assert.That(evidence.Sources[0].Acknowledgement, Is.EqualTo("concluded"));
            Assert.That(evidence.Sources[1].Pointer, Is.EqualTo(Observed));
            Assert.That(evidence.Sources[1].Role, Is.EqualTo(CycloneDxLicenseRole.Observation));
            Assert.That(evidence.Sources[1].RawValue.GetString(), Is.EqualTo(original));
            Assert.That(evidence.Sources[1].RawValue.GetRawText(), Is.EqualTo(JsonSerializer.Serialize(original)));
            if(agreement.HasValue) {
                var comparison = evidence.Conclusion!.Comparison;
                Assert.That(comparison.Relationship, Is.EqualTo(ConclusionRelationship.UniqueSelection));
                Assert.That(comparison.InferredSelection!.SourceKey, Is.EqualTo(Observed));
                Assert.That(comparison.InferredSelection.Selections.Selections, Is.EqualTo(new[] { new OrSelection(3, 19, 0) }));
                Assert.That(evidence.Conclusion.ReplayEvaluation!.Finding.Decision,
                    Is.EqualTo(reason == ProhibitedPresence ? Deny : Allow));
            }
            if(reason == ProhibitedPresence) {
                var cause = evidence.EffectiveCause;
                Assert.That(cause.Pointer, Is.EqualTo(Observed));
                Assert.That(cause.ProhibitedTerm, Is.EqualTo("GPL-3.0-only"));
                Assert.That((cause.Finding.Span?.Start, cause.Finding.Span?.Length), Is.EqualTo((10, 12)));
                Assert.That(result.Report.Findings[0].Evaluation.SourceText, Is.EqualTo(original));
            }
            Assert.That(result.Report.Findings[0].Evaluation.GetActionSummary().CurrentActions, Is.Empty);
        }
        [TestCase(false, false)]
        [TestCase(false, true)]
        [TestCase(true, false)]
        [TestCase(true, true)]
        public void ChecksThePairedAliasBaseWithOrWithoutASuppliedBinding(bool global, bool supplied) {
            const string original = "MIT OR GPL-2.0-with-classpath-exception";
            string rules = global ? "\"globalProhibitions\":[\"GPL-2.0-only\"]" : "\"profiles\":{\"default\":[\"GPL-2.0-only\"]}";
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"pair-ban","allow":["MIT"],
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},{{rules}}}
                """);
            var selection = supplied ? new ConclusionSelection(Observed, new(original, [new(0, original.Length, 0)])) : null;
            var mode = supplied ? CycloneDxConclusionMode.Audit : CycloneDxConclusionMode.AcceptUniqueSelection;
            var options = new CycloneDxEvidenceOptions { ConclusionMode = mode, CheckAllEvidencePresence = false };
            string json = Document(Pair(Id("MIT"), original));
            var report = supplied ? Analyze(json, policy, occurrenceOptions: _ => new() { Evidence = options, Selection = selection })
                : Analyze(json, policy, options);
            var evidence = report.Evidence.Single();
            var direct = ComplianceEngine.EvaluateConclusion(Source(Observed, original), Source(Primary, "MIT"), policy, trustMode:
                supplied ? ConclusionTrustMode.Audit : ConclusionTrustMode.AcceptUniqueSelection, selection: selection);
            Assert.That(direct.Agreement, Is.EqualTo(supplied ? ConclusionAgreement.SuppliedSelection : ConclusionAgreement.InferredSelection));
            Assert.That(evidence.Conclusion!.Agreement, Is.EqualTo(direct.Agreement));
            Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(direct.EffectiveFinding.Source.Key));
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(evidence.EffectiveCause.ProhibitedTerm, Is.EqualTo("GPL-2.0-only"));
            Assert.That(evidence.EffectiveCause.Finding.Span, Is.EqualTo(direct.EffectiveFinding.Finding.Span));
            Assert.That(evidence.Causes.Count(cause => cause.ProhibitedTerm == "GPL-2.0-only"), Is.EqualTo(1));
            AssertNoAdvice(report);
        }
        [Test]
        public void RetainsOriginalAndMappedPresenceRulesAtTheirOwnSpans() {
            const string text = "  (MIT OR gpl-2.0 WITH llvm-exception)";
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"paired-alias-presence","allow":["MIT"],
                 "termAliases":{"GPL-2.0":"GPL-2.0-only"},
                 "globalProhibitions":["GPL-2.0","GPL-2.0 WITH LLVM-exception",
                                      "GPL-2.0-only","GPL-2.0-only WITH LLVM-exception"]}
                """);
            var report = Analyze(Document(Pair(Id("MIT"), text)), policy,
                new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection });
            var evidence = report.Evidence.Single();
            Assert.That(evidence.Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(evidence.Coverage.IsComplete, Is.True);
            Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(Observed));
            Assert.That(evidence.EffectiveCause.ProhibitedTerm, Is.EqualTo("GPL-2.0"));
            var hits = evidence.Causes.Where(cause => cause.ProhibitedTerm is not null).ToArray();
            Assert.That(hits.Select(cause => cause.Pointer), Is.EqualTo(new[] { Observed, Observed, Observed, Observed }));
            Assert.That(hits.Select(cause => (cause.ProhibitedTerm, cause.Finding.Span?.Start, cause.Finding.Span?.Length)),
                Is.EqualTo(new[] { ("GPL-2.0", 10, 7), ("GPL-2.0 WITH LLVM-exception", 10, 27),
                    ("GPL-2.0-only", 10, 27), ("GPL-2.0-only WITH LLVM-exception", 10, 27) }));
            Assert.That(hits[0].Finding.Operand, Is.EqualTo("gpl-2.0"));
            Assert.That(hits[3].Finding.Operand, Is.EqualTo("gpl-2.0 WITH llvm-exception"));
            Assert.That((hits[3].Finding.LicenseSpan?.Start, hits[3].Finding.LicenseSpan?.Length), Is.EqualTo((10, 7)));
            Assert.That((hits[3].Finding.ExceptionSpan?.Start, hits[3].Finding.ExceptionSpan?.Length), Is.EqualTo((23, 14)));
            AssertNoAdvice(report);
        }
        [Test]
        public void ChecksTheConclusionAndKeepsUnrelatedPresenceOptional() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"presence","allow":["MIT"],"globalProhibitions":["GPL-3.0-only"]}
                """);
            var options = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.Audit };
            var paired = Analyze(Document(Pair(Id("GPL-3.0-only"), "MIT")), policy, options);
            Assert.That(paired.Evidence.Single().EffectiveCause.Pointer, Is.EqualTo(Primary));
            Assert.That(paired.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            string json = Document(Pair(Id("MIT"), "MIT", extra: "," + Expression("GPL-3.0-only", null)));
            var off = Analyze(json, policy, options);
            var on = Analyze(json, policy, new() { ConclusionMode = options.ConclusionMode, CheckAllEvidencePresence = true });
            Assert.That(off.Report.Findings.Single().Evaluation.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(on.Report.Findings.Single().Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
        }
        [Test]
        public void NestedConclusionKeepsBothMissingProfileFactsAndThePresenceBan() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"presence","allow":["MIT"],"globalProhibitions":["GPL-3.0-only"]}
                """);
            var options = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection };
            var report = Analyze(Document(Pair(Id("MIT"), Declaration)), policy, options, new() { Profile = "absent" });
            var evidence = report.Evidence.Single();
            var conclusion = evidence.Conclusion!;
            var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report);
            Assert.That(conclusion.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(conclusion.Causes.Where(cause => cause.Finding.Reason == ProfileUnconfigured).Select(cause => cause.Source.Key),
                Is.EqualTo(new[] { Observed, Primary }));
            Assert.That(conclusion.Causes.Single(cause => cause.Finding.Reason == ProhibitedPresence).Source.Key, Is.EqualTo(Observed));
            Assert.That(evidence.Causes.Where(cause => cause.Finding.Reason == ProfileUnconfigured).Select(cause => cause.Pointer),
                Is.EqualTo(new[] { Observed, Primary }));
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(aggregate.Summary.Included.Single().Evidence?.Conclusion, Is.SameAs(conclusion));
            AssertNoAdvice(report);
        }
        [Test]
        public void PairedPresenceAndAdmissionKeepTheReadableSide(
            [Values(ConclusionTrustMode.Audit, ConclusionTrustMode.AcceptUniqueSelection)] ConclusionTrustMode trust,
            [Values] bool scanAll,
            [Values("declared", "concluded", "both", "neither")] string readableBan) {
            const string banned = "GPL-3.0-only";
            const string primary = "/components/0/licenses/0/expression";
            bool declaredBan = readableBan is "declared" or "both";
            bool concludedBan = readableBan is "concluded" or "both";
            string original = declaredBan ? "MIT OR GPL-3.0-only" : "MIT";
            string conclusion = concludedBan ? banned : "MIT";
            if(readableBan == "declared")
                conclusion += new string(' ', 20);
            if(readableBan == "concluded")
                original += new string(' ', 20);
            var policy = Policy(19);
            var context = new ComplianceContext { Profile = "ban" };
            var direct = ComplianceEngine.EvaluateConclusion(Source(Observed, original), Source(primary, conclusion), policy, context, trust);
            var mode = trust == ConclusionTrustMode.Audit ? CycloneDxConclusionMode.Audit : CycloneDxConclusionMode.AcceptUniqueSelection;
            var report = Analyze(Document(Pair(Expression(conclusion, "concluded"), original)), policy,
                new() { ConclusionMode = mode, CheckAllEvidencePresence = scanAll }, context);
            var evidence = report.Evidence.Single();
            var evaluation = report.Report.Findings.Single().Evaluation;
            bool complete = readableBan is "both" or "neither";
            var expected = readableBan == "neither" ? (Allow, ListedAllow) : (Deny, ProhibitedPresence);
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo(expected));
            Assert.That((direct.EffectiveEvaluation.Finding.Decision, direct.EffectiveEvaluation.Finding.Reason), Is.EqualTo(expected));
            Assert.That(report.IsComplete, Is.EqualTo(complete));
            Assert.That(direct.IsComplete, Is.EqualTo(complete));
            Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(direct.EffectiveFinding.Source.Key));
            Assert.That(evidence.EffectiveCause.Finding.Span, Is.EqualTo(direct.EffectiveFinding.Finding.Span));
            var hits = evidence.Causes.Where(cause => cause.ProhibitedTerm == banned).Select(cause => cause.Pointer);
            Assert.That(hits, Is.EqualTo(readableBan switch {
                "declared" => new[] { Observed },
                "concluded" => new[] { primary },
                "both" => new[] { Observed, primary },
                _ => Array.Empty<string>()
            }));
            if(expected.Item1 == Deny)
                AssertNoAdvice(report);
        }
        [TestCase("GPL-3.0-only", ConclusionRelationship.UniqueSelection, ChoiceDenied)]
        [TestCase("ISC", ConclusionRelationship.Incompatible, SourceConflict)]
        public void PreservesConcludedDenialAndDoesNotUseRankToRewriteHistory(string conclusion,
            ConclusionRelationship relationship, ComplianceReason reason) {
            var result = Analyze(Document(Pair(Id(conclusion), Declaration)));
            Assert.That(result.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(reason));
        }
        [TestCase(CycloneDxConclusionMode.Audit, false)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, false)]
        [TestCase(CycloneDxConclusionMode.Audit, true)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, true)]
        public void MandatoryDeclarationDenialOutranksConflict(CycloneDxConclusionMode mode, bool bind) {
            string original = bind ? "(MIT OR Apache-2.0) AND GPL-3.0-only AND OFL-1.1" : "MIT AND GPL-3.0-only";
            var selection = bind ? new ConclusionSelection(Observed, new(original, [new(1, 17, 0)])) : null;
            var result = Analyze(Document(Pair(Id("MIT"), original)), options: new() { ConclusionMode = mode },
                occurrenceOptions: _ => new() { Selection = selection });
            var evidence = result.Evidence[0];
            var shared = evidence.Conclusion!;
            var evaluation = result.Report.Findings[0].Evaluation;
            Assert.That(shared.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.Incompatible));
            Assert.That(shared.Comparison.SuppliedSelection, Is.SameAs(selection));
            Assert.That(shared.Agreement, Is.EqualTo(ConclusionAgreement.Unresolved));
            Assert.That(shared.EffectiveFinding.Source.Key, Is.EqualTo(Observed));
            Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(Observed));
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo((Deny, AndDenied)));
            Assert.That(evaluation.SourceText, Is.EqualTo(original));
            Assert.That(evaluation.Finding.Children[1].Reason, Is.EqualTo(ListedDeny));
            Assert.That(evaluation.Finding.ConflictingObservations, Is.EqualTo(new[] { original }));
            Assert.That(evidence.Causes.Count(cause => cause.Finding.Reason == SourceConflict), Is.EqualTo(1));
            Assert.That(evidence.Sources[0].Evaluation.Finding.Decision, Is.EqualTo(Allow));
            Assert.That(evidence.Sources[1].Evaluation.Finding.Decision, Is.EqualTo(Deny));
            if(bind)
                Assert.That(shared.DeclarationEvaluation.GetActionSummary().CurrentActions.Single().Kind,
                    Is.EqualTo(ComplianceActionKind.VerifyNotice));
            Assert.That(evidence.ActionSourcePointer, Is.Null);
            Assert.That(evaluation.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(evaluation.GetActionSummary().BranchConditions, Is.Empty);
        }
        [Test]
        public void AnUnpairedObservationCannotContributeAnOrdinaryDenial() {
            string json = Document(Pair(Id("MIT"), "MIT AND GPL-3.0-only", extra: "," + Expression("MIT", "declared")));
            var result = Analyze(json);
            var evidence = result.Evidence[0];
            Assert.That(evidence.Conclusion, Is.Null);
            Assert.That(evidence.EffectiveCause.Finding.Decision, Is.EqualTo(Review));
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(evidence.Sources[1].Evaluation.Finding.Reason, Is.EqualTo(AndDenied));
        }
        [TestCase("MIT AND Apache-2.0", "MIT", ConclusionRelationship.Incompatible)]
        [TestCase("MIT AND MIT", "MIT", ConclusionRelationship.Incompatible)]
        [TestCase("(MIT OR GPL-3.0-only) AND Apache-2.0", "MIT AND Apache-2.0", ConclusionRelationship.SelectionRequired)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", "GPL-2.0-only WITH Classpath-exception-2.0",
            ConclusionRelationship.UniqueSelection)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", "GPL-2.0-only", ConclusionRelationship.Incompatible)]
        [TestCase("MIT+ OR Apache-2.0", "MIT", ConclusionRelationship.Incompatible)]
        public void KeepsMandatoryOperandsAndExactTerms(string original, string conclusion, ConclusionRelationship relationship) {
            var result = Analyze(Document(Pair(Expression(conclusion, "concluded"), original)));
            Assert.That(result.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(relationship));
            if(relationship == ConclusionRelationship.UniqueSelection)
                Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            else
                Assert.That(result.Evidence[0].Causes.Any(cause => cause.Finding.Reason == SourceConflict), Is.True);
        }
        [TestCase("default", true, "MIT AND Apache-2.0", ConclusionRelationship.ExplicitSelection, Allow, AndAllAllowed)]
        [TestCase("default", false, "MIT AND Apache-2.0", ConclusionRelationship.SelectionRequired, Review, SourceConflict)]
        [TestCase("default", true, "MIT", ConclusionRelationship.Incompatible, Review, SourceConflict)]
        [TestCase("ban", true, "MIT AND Apache-2.0", ConclusionRelationship.ExplicitSelection, Deny, ProhibitedPresence)]
        [TestCase("ban", false, "MIT AND Apache-2.0", ConclusionRelationship.SelectionRequired, Deny, ProhibitedPresence)]
        [TestCase("ban", true, "MIT", ConclusionRelationship.Incompatible, Deny, ProhibitedPresence)]
        public void CompoundReplayRequiresBindingAndRetainsMandatoryTermsAcrossProfiles(string profile, bool bind, string conclusion,
            ConclusionRelationship relationship, ComplianceDecision decision, ComplianceReason reason) {
            const string original = "(MIT OR GPL-3.0-only) AND Apache-2.0";
            var selection = bind ? new ConclusionSelection(Observed, new(original, [new(1, 19, 0)])) : null;
            var report = Analyze(Document(Pair(Expression(conclusion, "concluded"), original)), context: new() { Profile = profile },
                occurrenceOptions: _ => new() { Selection = selection });
            var evidence = report.Evidence[0];
            Assert.That(report.IsComplete, Is.True);
            Assert.That(evidence.Conclusion!.Comparison.Relationship, Is.EqualTo(relationship));
            Assert.That((evidence.EffectiveCause.Finding.Decision, evidence.EffectiveCause.Finding.Reason), Is.EqualTo((decision, reason)));
            if(reason == ProhibitedPresence) {
                Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(Observed));
                Assert.That((evidence.EffectiveCause.Finding.Span?.Start, evidence.EffectiveCause.Finding.Span?.Length), Is.EqualTo((8, 12)));
            }
        }
        [TestCase(0)]
        [TestCase(1)]
        public void RequiresAnExactOccurrenceForRepeatedMatches(int index) {
            const string original = "MIT OR MIT";
            string json = Document(Pair(Id("MIT"), original));
            var ambiguous = Analyze(json);
            Assert.That(ambiguous.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.AmbiguousSelection));
            Assert.That(ambiguous.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(SourceConflict));
            var audit = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.Audit };
            var verified = Analyze(json, options: audit, occurrenceOptions: _ => new() {
                Selection = new(Observed, new(original, [new(0, 10, index)]))
            });
            Assert.That(verified.Evidence[0].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(verified.Report.Findings[0].Evaluation.Finding.SelectedIndex, Is.EqualTo(index));
            Assert.That(verified.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
        }
        [Test]
        public void ReplaysTheFullNestedPathAndRejectsAnInactiveChild() {
            const string original = "(Apache-2.0 OR (MIT OR GPL-3.0-only))";
            string json = Document(Pair(Id("MIT"), original));
            var inferred = Analyze(json).Evidence[0].Conclusion!.Comparison.InferredSelection!;
            var outer = new OrSelection(1, 35, 1);
            var inner = new OrSelection(16, 19, 0);
            Assert.That(inferred.Selections.Selections, Is.EqualTo(new[] { outer, inner }));
            var replay = Analyze(json, occurrenceOptions: _ => new() { Selection = inferred });
            Assert.That(replay.Evidence[0].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(replay.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            var inactive = Analyze(json, occurrenceOptions: _ => new() {
                Selection = new(Observed, new(original, [outer with { OperandIndex = 0 }, inner]))
            });
            Assert.That(inactive.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.SelectionRejected));
            Assert.That(inactive.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(SelectionMismatch));
        }
        [TestCase("LicenseRef-Example OR MIT", null, ConclusionRelationship.ReferenceScopeUnverified)]
        [TestCase("LicenseRef-Example OR MIT", "sbom", ConclusionRelationship.UniqueSelection)]
        [TestCase("LicenseRef-example OR MIT", "sbom", ConclusionRelationship.Incompatible)]
        public void KeepsReferenceSpellingAndRequiresAssertedScope(string original, string? scope, ConclusionRelationship expected) {
            string json = Document(Pair(Expression("LicenseRef-Example", "concluded"), original));
            var result = Analyze(json, context: new() { Document = scope });
            var evidence = result.Evidence[0];
            Assert.That(evidence.Conclusion!.Comparison.Relationship, Is.EqualTo(expected));
            Assert.That(evidence.Conclusion.Comparison.Declaration.Document, Is.EqualTo(scope));
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Decision, Is.EqualTo(Review));
        }
        [TestCase(Observed, "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)", ConclusionRelationship.ExplicitSelection)]
        [TestCase(Primary, "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)", ConclusionRelationship.SelectionRejected)]
        [TestCase(Observed, " (MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)", ConclusionRelationship.SelectionRejected)]
        public void ChecksExactSourceBindingAndPreservesOpenChoices(string pointer, string supplied, ConclusionRelationship expected) {
            const string original = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)";
            string json = Document(Pair(Expression("MIT AND (Apache-2.0 OR OFL-1.1)", "concluded"), original));
            var result = Analyze(json, occurrenceOptions: _ => new() { Selection = new(pointer, new(supplied, [new(1, 19, 0)])) });
            var details = result.Evidence[0];
            var evaluation = result.Report.Findings[0].Evaluation;
            Assert.That(details.Conclusion!.Comparison.Relationship, Is.EqualTo(expected));
            if(expected == ConclusionRelationship.ExplicitSelection) {
                Assert.That(evaluation.Finding.Decision, Is.EqualTo(Conditional));
                Assert.That(details.ActionSourcePointer, Is.EqualTo(Observed));
                var action = evaluation.GetActionSummary().CurrentActions.Single();
                Assert.That(action.Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
                Assert.That((action.Span?.Start, action.Span?.Length), Is.EqualTo((27, 21)));
                Assert.That(evaluation.GetActionSummary().BranchConditions.Single().Action.Kind,
                    Is.EqualTo(ComplianceActionKind.VerifyNotice));
            }
            else {
                Assert.That(evaluation.Finding.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(evaluation.GetActionSummary().CurrentActions, Is.Empty);
            }
        }
        [Test]
        public void LegacyContextChoiceCannotMigrateFromPrimaryToObservations() {
            string json = Document(Pair(Id("MIT"), Declaration));
            using(var stream = Fixtures.Json(json)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, Policy(),
                    contextForComponent: _ => new() { OrSelections = new(Declaration, [new(0, 19, 0)]) });
                Assert.That(report.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(report.Evidence[0].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.Unresolved));
            }
        }
        [TestCase(null, 1, 0)]
        [TestCase(1, 1, 1)]
        public void RecomputedCausesKeepDistinctBindingsAndSourcePointers(int? operand, int openCauses, int chosenCauses) {
            const string text = "MIT OR Apache-2.0";
            const string primary = "/components/0/licenses/0/expression";
            string json = Document(Pair(Expression(text, "concluded"), text));
            var batch = new OrSelectionSet(text, operand is int index ? [new(0, 17, index)] : []);
            using(var document = Fixtures.Json(json)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, Policy(),
                    contextForComponent: _ => new() { OrSelections = batch });
                var evidence = report.Evidence.Single();
                Assert.That(evidence.Causes.Count(cause => cause.Pointer == primary && cause.Finding.Reason == ChoiceRequired),
                    Is.EqualTo(openCauses));
                Assert.That(evidence.Causes.Count(cause => cause.Pointer == primary && cause.Finding.Reason == ChoiceAllowed),
                    Is.EqualTo(chosenCauses));
                Assert.That(evidence.Causes.Count(cause => cause.Pointer == Observed && cause.Finding.Reason == ChoiceRequired), Is.EqualTo(1));
                if(operand is not null)
                    Assert.That(evidence.Causes.Single(cause => cause.Finding.Reason == ChoiceAllowed).Finding.SelectedIndex, Is.EqualTo(operand));
            }
        }
        [Test]
        public void CanReplayANewChoiceOnThePrimarySource() {
            const string original = "Apache-2.0 OR MIT";
            string json = Document("\"licenses\":[" + Expression(original, null) + "]");
            var open = Analyze(json);
            Assert.That(open.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceRequired));
            var recommendation = ComplianceEngine.AnalyzeAlternatives(original, Policy()).GetRecommendation().Recommendation!;
            Assert.That(recommendation.LicenseId, Is.EqualTo("MIT"));
            const string pointer = "/components/0/licenses/0/expression";
            var chosen = Analyze(json, occurrenceOptions: _ => new() { Selection = new(pointer, recommendation.Route.Selections) });
            Assert.That(chosen.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
            Assert.That(chosen.Report.Findings[0].Evaluation.Finding.SelectedIndex, Is.EqualTo(1));
            Assert.That(chosen.Evidence[0].Conclusion, Is.Null);
        }
        [TestCase("GPL-3.0-only", ListedDeny)]
        [TestCase("GPL-3.0-only AND OFL-1.1", AndDenied)]
        [TestCase("GPL-3.0-only OR GPL-2.0-only", OrAllDenied)]
        public void KeepsAnIndependentPrimaryDenialAfterRejectedChoices(string text, ComplianceReason reason) {
            const string key = "/components/0/licenses/0/expression";
            foreach(bool exhaust in new[] { false, true }) {
                string evidence = exhaust ? ",\"evidence\":{\"licenses\":[" + Expression(new string('x', 201), null) + "]}" : "";
                string json = Document("\"licenses\":[" + Expression(text, null) + "]" + evidence);
                foreach(var choice in new[] { new ConclusionSelection(key, new("stale", [])), new("wrong", new(text, [])) }) {
                    var report = Analyze(json, occurrenceOptions: _ => new() { Selection = choice });
                    var details = report.Evidence.Single();
                    Assert.That(report.IsComplete, Is.EqualTo(!exhaust));
                    Assert.That(details.RequestedSelection, Is.SameAs(choice));
                    Assert.That(details.EffectiveCause.Pointer, Is.EqualTo(key));
                    Assert.That(details.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
                    Assert.That(details.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(1));
                    AssertNoAdvice(report);
                }
            }
        }
        [Test]
        public void PairDecisionMatrix(
            [Values(ConclusionTrustMode.Audit, ConclusionTrustMode.AcceptUniqueSelection)] ConclusionTrustMode trust,
            [Values] bool scanAll,
            [Values("none", "observed", "wrong-source")] string binding,
            [Values("none", "entries", "characters", "expression")] string budget) {
            string json = Document(Pair(Id("MIT"), Declaration));
            var limits = new ComplianceLimits {
                MaxLicenseEvidenceEntries = budget == "entries" ? 1 : 2,
                MaxLicenseEvidenceCharacters = budget == "characters" ? 3 : 22
            };
            var policy = Policy(budget == "expression" ? 3 : 19);
            var mode = trust == ConclusionTrustMode.Audit ? CycloneDxConclusionMode.Audit : CycloneDxConclusionMode.AcceptUniqueSelection;
            var options = new CycloneDxEvidenceOptions { ConclusionMode = mode, CheckAllEvidencePresence = scanAll };
            var selection = binding == "none" ? null : new ConclusionSelection(binding == "observed" ? Observed : Primary,
                new(Declaration, [new(0, 19, 0)]));
            var report = Analyze(json, policy, options, limits: limits, occurrenceOptions: _ => new() { Selection = selection });
            var details = report.Evidence.Single();
            var evaluation = report.Report.Findings.Single().Evaluation;
            bool complete = budget == "none";
            bool wrong = binding == "wrong-source";
            bool accepted = complete && (binding == "observed" || !wrong && trust == ConclusionTrustMode.AcceptUniqueSelection);
            var expected = wrong ? (Invalid, SelectionMismatch) : !complete ? (Unknown, LimitExceeded) :
                accepted ? (Allow, ChoiceAllowed) : (Review, SourceConflict);
            Assert.That(report.IsComplete, Is.EqualTo(complete));
            Assert.That(details.Coverage.IsComplete, Is.EqualTo(complete));
            Assert.That(details.RequestedSelection, Is.SameAs(selection));
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo(expected));
            Assert.That(details.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch), Is.EqualTo(wrong ? 1 : 0));
            string budgetPointer = budget == "entries" ? "/components/0/evidence/licenses/0" : Observed;
            var budgetCauses = details.Causes.Where(cause => cause.Finding.Reason == LimitExceeded);
            Assert.That(budgetCauses.Select(cause => cause.Pointer), Is.EqualTo(complete ? Array.Empty<string>() : new[] { budgetPointer }));
            Assert.That(details.Coverage.FirstSkippedPointer,
                Is.EqualTo(budget is "entries" or "characters" ? budgetPointer : null));
            if(budget == "expression")
                Assert.That(budgetCauses.Single().Finding.Diagnostics.Single().Limit!.Kind, Is.EqualTo(SpdxParseLimitKind.InputLength));
            if(wrong)
                Assert.That(details.EffectiveCause.Pointer, Is.EqualTo(Observed));
            if(complete || budget == "expression") {
                var direct = ComplianceEngine.EvaluateConclusion(Source(Observed, Declaration), Source(Primary, "MIT"), policy,
                    trustMode: trust, selection: selection);
                Assert.That((direct.EffectiveEvaluation.Finding.Decision, direct.EffectiveEvaluation.Finding.Reason), Is.EqualTo(expected));
                Assert.That(direct.EffectiveFinding.Source.Key, Is.EqualTo(details.EffectiveCause.Pointer));
                if(complete) {
                    var agreement = binding == "observed" ? ConclusionAgreement.SuppliedSelection :
                        accepted ? ConclusionAgreement.InferredSelection : ConclusionAgreement.Unresolved;
                    Assert.That(details.Conclusion!.Agreement, Is.EqualTo(agreement));
                    Assert.That(direct.Agreement, Is.EqualTo(agreement));
                    Assert.That(details.Conclusion.Comparison.Relationship, Is.EqualTo(direct.Comparison.Relationship));
                }
            }
            if(!complete)
                Assert.That(details.Conclusion, Is.Null);
            if(accepted) {
                Assert.That(evaluation.ActionSourceKey, Is.EqualTo(Observed));
                Assert.That(evaluation.Finding.SelectedIndex, Is.Zero);
            }
            else
                AssertNoAdvice(report);
        }
        [TestCase("0/expression", LimitExceeded)]
        [TestCase("1/license/id", LimitExceeded)]
        [TestCase("2/expression", SelectionMismatch)]
        [TestCase("98/expression", SelectionMismatch)]
        [TestCase("xyz/expression", SelectionMismatch)]
        [TestCase("00/expression", SelectionMismatch)]
        [TestCase("+0/expression", SelectionMismatch)]
        [TestCase("-0/expression", SelectionMismatch)]
        [TestCase("0\0/expression", SelectionMismatch)]
        [TestCase("2147483648/expression", SelectionMismatch)]
        [TestCase("0/other/expression", SelectionMismatch)]
        [TestCase("0/license/name", SelectionMismatch)]
        public void ChecksCanonicalPointersAgainstTheUnvisitedEntryRange(string relative, ComplianceReason reason) {
            string json = Document(Pair(Id("MIT"), Declaration, extra: "," + Id("MIT", null)));
            string key = "/components/0/evidence/licenses/" + relative;
            var report = AnalyzeWithEntryLimit(json, 1, key, new("MIT", []), reason);
            Assert.That(report.Evidence.Single().Sources.Select(source => source.Pointer), Is.EqualTo(new[] { Primary }));
        }
        [TestCase(Declaration, 19, 1, LimitExceeded)]
        [TestCase(Declaration, 19, 2, SelectionMismatch)]
        [TestCase(Declaration, 18, 1, SelectionMismatch)]
        [TestCase("MIT", 3, 0, SelectionMismatch)]
        public void ChecksTheKnownPrimaryBatchWithoutApplyingAConditionalChoice(string text, int length, int operand, ComplianceReason reason) {
            const string primary = "/components/0/licenses/0/expression";
            string json = Document(Pair(Expression(Declaration, "concluded"), Declaration, extra: "," + Id("MIT", null)));
            var report = AnalyzeWithEntryLimit(json, 1, primary, new(text, [new(0, length, operand)]), reason);
            var evidence = report.Evidence.Single();
            Assert.That(evidence.Sources.Single().Evaluation.Finding.Reason, Is.EqualTo(ChoiceRequired));
            Assert.That(evidence.Causes.Any(cause => cause.Finding.Reason == ChoiceDenied), Is.False);
        }
        [TestCase("declared", "0/expression", Declaration, 0, LimitExceeded)]
        [TestCase("declared", "0/expression", "MIT", 0, SelectionMismatch)]
        [TestCase("declared", "0/expression", Declaration, 2, SelectionMismatch)]
        [TestCase("declared", "0/license/id", Declaration, 0, SelectionMismatch)]
        [TestCase("declared", "1/expression", Declaration, 0, SelectionMismatch)]
        [TestCase("concluded", "0/expression", Declaration, 0, SelectionMismatch)]
        [TestCase("concluded", "1/expression", Declaration, 0, SelectionMismatch)]
        public void UsesProcessedSlotsToRuleOutBindingsBeforeTheEntryLimit(string acknowledgement, string relative,
            string text, int operand, ComplianceReason reason) {
            string observation = Expression(Declaration, acknowledgement);
            string json = Document("\"licenses\":[" + Id("MIT") + "],\"evidence\":{\"licenses\":[" + observation + "," +
                Expression(Declaration, "declared") + "]}");
            string key = "/components/0/evidence/licenses/" + relative;
            var report = AnalyzeWithEntryLimit(json, 2, key, new(text, [new(0, text.Length, operand)]), reason);
            if(acknowledgement == "declared" && key == Observed && reason == SelectionMismatch)
                Assert.That(report.Evidence.Single().EffectiveCause.Pointer, Is.EqualTo(Observed));
        }
        [TestCase("0/expression", SelectionMismatch)]
        [TestCase("1/expression", LimitExceeded)]
        public void KeepsAnUnvisitedCandidatePossibleAfterAProcessedFileObservation(string relative, ComplianceReason reason) {
            const string file = """{"license":{"name":"NOTICE.txt"}}""";
            string json = Document("\"licenses\":[" + Id("MIT") + "],\"evidence\":{\"licenses\":[" + file + "," +
                Expression(Declaration, "declared") + "]}");
            AnalyzeWithEntryLimit(json, 2, "/components/0/evidence/licenses/" + relative,
                new(Declaration, [new(0, 19, 0)]), reason);
        }
        [Test]
        public void CanApplyAKnownPrimaryChoiceWhenNoPairIsPossible() {
            const string primary = "/components/0/licenses/0/expression";
            string json = Document("\"licenses\":[" + Expression(Declaration, "concluded") + "],\"evidence\":{\"licenses\":[" +
                Id("Apache-2.0", null) + "," + Expression(Declaration, "declared") + "]}");
            var report = AnalyzeWithEntryLimit(json, 2, primary, new(Declaration, [new(0, 19, 1)]), ChoiceDenied);
            Assert.That(report.Evidence.Single().EffectiveCause.Pointer, Is.EqualTo(primary));
        }
        [TestCase("declared", AndDenied)]
        [TestCase(null, LimitExceeded)]
        [TestCase("concluded", LimitExceeded)]
        public void AnUnreadableConclusionKeepsOnlyApplicableObservedDenials(string? acknowledgement, ComplianceReason reason) {
            const string original = "MIT AND GPL-3.0-only";
            string padded = "MIT" + new string(' ', 25);
            string properties = "\"licenses\":[" + Expression(padded, "concluded") + "],\"evidence\":{\"licenses\":[" +
                Expression(original, acknowledgement) + "]}";
            var report = Analyze(Document(properties), Policy(24));
            var evidence = report.Evidence.Single();
            Assert.That(evidence.Coverage.IsComplete, Is.False);
            Assert.That(evidence.Conclusion, Is.Null);
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
            Assert.That(evidence.Sources.Single(source => source.Pointer == Observed).Evaluation.Finding.Reason, Is.EqualTo(AndDenied));
            if(acknowledgement == "declared") {
                var direct = ComplianceEngine.EvaluateConclusion(Source(Observed, original), Source("concluded", padded), Policy(24));
                Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(direct.EffectiveFinding.Source.Key));
                Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(direct.EffectiveFinding.Finding.Reason));
            }
            AssertNoAdvice(report);
        }
        [Test]
        public void AnExhaustedFileObservationPreventsAcceptanceButKeepsKnownPairPresence() {
            const string fileOnly = """{"license":{"name":"NOTICE-with-a-long-file-name.txt"}}""";
            string json = Document(Pair(Id("MIT"), Declaration, extra: "," + fileOnly));
            var selection = new ConclusionSelection(Observed, new(Declaration, [new(0, 19, 0)]));
            var policy = Policy(22);
            var opts = new CycloneDxEvidenceOptions { CheckAllEvidencePresence = false };
            Func<ComponentOccurrence, CycloneDxOccurrenceOptions?> local = _ => new() { Selection = selection };
            var report = Analyze(json, policy, opts, occurrenceOptions: local);
            Assert.That(report.IsComplete, Is.False);
            Assert.That(report.Evidence.Single().Conclusion, Is.Null);
            Assert.That(report.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
            AssertNoAdvice(report);
            var banned = Analyze(json, policy, opts, new() { Profile = "ban" }, occurrenceOptions: local);
            Assert.That(banned.IsComplete, Is.False);
            Assert.That(banned.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(banned.Evidence.Single().EffectiveCause.Pointer, Is.EqualTo(Observed));
            AssertNoAdvice(banned);
        }
        [Test]
        public void KeepsAnIndependentlyInvalidPrimaryAndALegacyContextBatchInItsOwnField() {
            string syntax = Document(Pair(Expression("MIT OR", "concluded"), new string('x', 201)));
            var invalid = Analyze(syntax);
            Assert.That(invalid.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(InvalidSyntax));
            Assert.That(invalid.IsComplete, Is.False);
            AssertNoAdvice(invalid);
            string padded = Declaration + new string(' ', 25);
            string json = Document(Pair(Expression(padded, "concluded"), "MIT"));
            var policy = Policy(22);
            using(var stream = Fixtures.Json(json)) {
                var matching = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, contextForComponent: _ =>
                    new() { OrSelections = new(padded, [new(0, 19, 0)]) });
                Assert.That(matching.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
                AssertNoAdvice(matching);
                stream.Position = 0;
                var stale = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, contextForComponent: _ =>
                    new() { OrSelections = new(Declaration, [new(0, 19, 0)]) });
                Assert.That(stale.Evidence.Single().EffectiveCause.Finding.Reason, Is.EqualTo(SelectionMismatch));
                Assert.That(stale.Evidence.Single().EffectiveCause.Pointer, Is.EqualTo("/components/0/licenses/0/expression"));
                Assert.That(stale.IsComplete, Is.False);
                AssertNoAdvice(stale);
            }
        }
        [Test]
        public void AReplayThatDisagreesCannotVetoTheOccurrenceWithAChoiceSpecificDenial() {
            var choice = new ConclusionSelection(Observed, new(Declaration, [new(0, 19, 1)]));
            var report = Analyze(Document(Pair(Id("MIT"), Declaration)), occurrenceOptions: _ => new() { Selection = choice });
            var details = report.Evidence.Single();
            Assert.That(details.Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.Incompatible));
            Assert.That(details.Conclusion.DeclarationEvaluation.Finding.Reason, Is.EqualTo(ChoiceDenied));
            Assert.That(details.EffectiveCause.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(details.Sources.Single(source => source.Pointer == Observed).Evaluation.Finding.Reason, Is.EqualTo(ChoiceRequired));
            AssertNoAdvice(report);
        }
        [TestCase(1, ProfileUnconfigured)]
        [TestCase(5, SelectionMismatch)]
        public void KeepsBindingValidityIndependentOfAnUnknownProfile(int index, ComplianceReason expected) {
            const string original = "Apache-2.0 OR MIT";
            string json = Document("\"licenses\":[" + Expression(original, null) + "]");
            const string pointer = "/components/0/licenses/0/expression";
            var report = Analyze(json, context: new() { Profile = "absent" }, occurrenceOptions: _ =>
                new() { Selection = new(pointer, new(original, [new(0, 17, index)])) });
            Assert.That(report.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(expected));
            Assert.That(report.Report.Findings[0].Evaluation.GetActionSummary().CurrentActions, Is.Empty);
        }
        [TestCase(CycloneDxConclusionMode.Legacy, false)]
        [TestCase(CycloneDxConclusionMode.Legacy, true)]
        [TestCase(CycloneDxConclusionMode.Audit, false)]
        [TestCase(CycloneDxConclusionMode.AcceptUniqueSelection, true)]
        public void FailedCorrectionsSuppressAdviceEvenWhenMandatoryDenialWins(CycloneDxConclusionMode mode, bool typed) {
            const string text = "GPL-3.0-only AND OFL-1.1 AND (MIT OR Apache-2.0)";
            string component = "\"licenses\":[" + Expression(text, null) + "]";
            var policy = CorrectionPolicy();
            var options = new CycloneDxEvidenceOptions { ConclusionMode = mode, CheckAllEvidencePresence = false };
            Func<ComponentOccurrence, CycloneDxOccurrenceOptions?> local =
                _ => typed ? new() { CorrectionArtifactKind = "nuget" } : null;
            var denied = Analyze(Document(component + FailedCorrection), policy, options, occurrenceOptions: local);
            var evidence = denied.Evidence.Single();
            Assert.That(denied.Report.Findings.Single().Correction!.Status, Is.EqualTo(CorrectionStatus.InvalidProvenance));
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(evidence.EffectiveCause.Finding.Children[1].Reason, Is.EqualTo(NoticeUnverified));
            Assert.That(evidence.Causes.Single(cause => cause.Finding.Reason == CorrectionMismatch).Pointer, Is.EqualTo("/components/0"));
            Assert.That(evidence.Sources.Single(source => source.Role == CycloneDxLicenseRole.Primary).Evaluation.GetActionSummary()
                .CurrentActions.Select(action => action.Kind), Does.Contain(ComplianceActionKind.VerifyNotice));
            AssertNoAdvice(denied);
            var plain = Analyze(Document(component), policy, options, occurrenceOptions: local);
            var ordinary = plain.Report.Findings.Single().Evaluation;
            Assert.That(ordinary.Finding.Reason, Is.EqualTo(AndDenied));
            Assert.That(ordinary.GetActionSummary().CurrentActions.Select(action => action.Kind),
                Is.EquivalentTo(new[] { ComplianceActionKind.VerifyNotice, ComplianceActionKind.RecordChoice }));
        }
        [TestCase(1, 1)]
        [TestCase(2, 0)]
        public void PlainReportsAndAggregatesRespectTheSchemaOneAdviceContract(int schema, int plainActionCount) {
            const string text = "GPL-3.0-only AND OFL-1.1";
            string component = "\"licenses\":[" + Expression(text, null) + "]" + FailedCorrection;
            using(var stream = Fixtures.Json(Document(component))) {
                var ordinary = CycloneDxComplianceAnalyzer.Analyze(stream, CorrectionPolicy(schema: schema));
                var evaluation = ordinary.Findings.Single().Evaluation;
                Assert.That(evaluation.Finding.Reason, Is.EqualTo(AndDenied));
                Assert.That(evaluation.GetActionSummary().CurrentActions, Has.Length.EqualTo(plainActionCount));
                var aggregate = ComplianceAggregator.AggregateCycloneDx(ordinary);
                Assert.That(aggregate.Summary.Policies.Single().Actions, Is.Empty);
            }
        }
        [Test]
        public void CorrectionKeepsWrappedTreeCoordinatesForPlainDetailedAndAggregateResults() {
            const string original = "\r\n(MIT OR GPL-3.0-only)\t";
            string child = Pair(Id("MIT"), original) + FailedCorrection;
            const string occurrence = "/components/0/components/0";
            const string pointer = occurrence + "/evidence/licenses/0/expression";
            string json = Document("\"components\":[{" + child + "}]");
            var policy = CorrectionPolicy(verify: true);
            var detailed = Analyze(json, policy);
            var evidence = detailed.Evidence[1];
            var ranking = new ComplianceLicensePreferences(["MIT"]);
            var standalone = ComplianceEngine.AnalyzeAlternatives(original, policy);
            Assert.That(standalone.GetRecommendation(ranking).Recommendation!.LicenseId, Is.EqualTo("MIT"));
            Assert.That(detailed.Report.Findings[1].Evaluation.AreActionsSuppressed, Is.True);
            Assert.That(detailed.Report.Findings[1].Evaluation.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(occurrence));
            Assert.That(evidence.Causes.Count(cause => cause.Finding.Reason == CorrectionMismatch), Is.EqualTo(1));
            Assert.That(evidence.Sources.Single(source => source.Pointer == pointer).RawValue.GetRawText(), Is.EqualTo(JsonSerializer.Serialize(original)));
            using(var stream = Fixtures.Json(json)) {
                var ordinary = CycloneDxComplianceAnalyzer.Analyze(stream, policy);
                var aggregate = ComplianceAggregator.AggregateCycloneDx(ordinary, item => item.Role == ComponentRole.Nested);
                var detailedAggregate = ComplianceAggregator.AggregateDetailedCycloneDx(detailed, item => item.Role == ComponentRole.Nested);
                foreach(var evaluation in new[] { ordinary.Findings[1].Evaluation, detailed.Report.Findings[1].Evaluation,
                    aggregate.Summary.Included.Single().Evaluation, detailedAggregate.Summary.Included.Single().Evaluation }) {
                    Assert.That(evaluation.SourceKey, Is.EqualTo(pointer));
                    Assert.That(evaluation.SourceText, Is.EqualTo(original));
                    Assert.That(evaluation.Finding.Reason, Is.EqualTo(CorrectionMismatch));
                    var tree = evaluation.Finding.Children.Single();
                    Assert.That(tree.Operand, Is.EqualTo("(MIT OR GPL-3.0-only)"));
                    Assert.That((tree.Span?.Start, tree.Span?.Length), Is.EqualTo((2, 21)));
                    Assert.That(evaluation.ActionSourceKey, Is.Null);
                }
                Assert.That(aggregate.Summary.Policies.Single().Actions, Is.Empty);
                Assert.That(detailedAggregate.Summary.Policies.Single().Actions, Is.Empty);
            }
        }
        [Test]
        public void EvaluationCopiesFollowTheReplacementFindingAndItsSource() {
            const string text = "MIT OR Apache-2.0";
            var policy = Policy();
            var report = Analyze(Document(Pair(Id("MIT"), text)), policy,
                new() { ConclusionMode = CycloneDxConclusionMode.Audit });
            var observed = report.Evidence[0].Sources.Single(source => source.Role == CycloneDxLicenseRole.Observation).Evaluation;
            var combined = Analyze(Document(Pair(Expression(text, "concluded"), text)), policy).Report.Findings[0].Evaluation;
            var open = ComplianceEngine.Evaluate(text, policy);
            var blocked = report.Report.Findings[0].Evaluation;
            var allowed = ComplianceEngine.Evaluate("MIT", policy);
            var withAllowed = combined with { SourceText = allowed.SourceText, Finding = allowed.Finding };
            var withBlocked = open with { SourceText = blocked.SourceText, Finding = blocked.Finding };
            var withOpen = blocked with { SourceText = open.SourceText, Finding = open.Finding };
            Assert.That(observed.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(combined.ActionSourceKey, Is.EqualTo(Observed));
            Assert.That(combined.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(withAllowed.SourceKey, Is.Null);
            Assert.That(withAllowed.EffectiveProfile, Is.EqualTo("default"));
            Assert.That(withAllowed.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(withOpen.SourceKey, Is.Null);
            Assert.That(withOpen.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(withBlocked.AreActionsSuppressed, Is.True);
            Assert.That(withBlocked.SourceKey, Is.EqualTo(blocked.SourceKey));
            Assert.That(withBlocked.GetActionSummary().CurrentActions, Is.Empty);
        }
        [Test]
        public void RebuildingAndReplacingADenialRetainsOnlyTheMatchingBlocker() {
            const string text = "GPL-3.0-only AND OFL-1.1 AND (MIT OR Apache-2.0)";
            const string pointer = "/components/0/licenses/0/expression";
            const string component = "\"licenses\":[{\"expression\":\"" + text + "\"}]";
            var policy = CorrectionPolicy();
            var report = Analyze(Document(component + FailedCorrection), policy);
            var blocked = report.Report.Findings[0].Evaluation;
            var plain = Analyze(Document(component), policy).Report.Findings[0].Evaluation;
            var (identity, profile, source, finding, complete) = blocked;
            var rebuilt = new ComplianceEvaluation(identity, profile, source, finding, complete);
            Assert.That(report.Evidence[0].EffectiveCause.Finding, Is.SameAs(finding));
            var movedBlock = plain with { Finding = blocked.Finding };
            foreach(var evaluation in new[] { blocked with { }, rebuilt, movedBlock }) {
                Assert.That(evaluation.Finding.Reason, Is.EqualTo(AndDenied));
                Assert.That(evaluation.SourceKey, Is.EqualTo(pointer));
                Assert.That(evaluation.EffectiveProfile, Is.EqualTo("default"));
                Assert.That(evaluation.AreActionsSuppressed, Is.True);
                Assert.That(evaluation.ActionFinding, Is.Null);
                Assert.That(evaluation.ActionSourceKey, Is.Null);
                Assert.That(evaluation.ActionSourceText, Is.Null);
            }
            var movedAdvice = blocked with { Finding = plain.Finding };
            Assert.That(movedAdvice.GetActionSummary().CurrentActions.Select(action => action.Kind),
                Is.EquivalentTo(new[] { ComplianceActionKind.VerifyNotice, ComplianceActionKind.RecordChoice }));
            Assert.That(movedAdvice.ActionSourceKey, Is.EqualTo(pointer));
            Assert.That(movedAdvice.ActionSourceText, Is.EqualTo(text));
            var edited = plain with { SourceText = " " + text };
            var changedProfile = plain with { Profile = "new-profile" };
            foreach(var evaluation in new[] { edited, changedProfile }) {
                Assert.That(evaluation.SourceKey, Is.Null);
                Assert.That(evaluation.AreActionsSuppressed, Is.True);
            }
            Assert.That(edited.EffectiveProfile, Is.EqualTo("default"));
            Assert.That(changedProfile.EffectiveProfile, Is.Null);
            var group = ComplianceAggregator.Aggregate([
                new("rebuilt", rebuilt), new("blocked", movedBlock), new("eligible", movedAdvice),
                new("edited", edited), new("profile", changedProfile)
            ]).Policies.Single(item => item.Profile == "default");
            Assert.That(group.Actions.SelectMany(bucket => bucket.Current).Select(item => item.Occurrence.Source),
                Is.EqualTo(new[] { "eligible", "eligible" }));
            Assert.That(JsonSerializer.Serialize(rebuilt), Is.EqualTo(JsonSerializer.Serialize(blocked)));
        }
        [TestCase("MIT", "", ChoiceAllowed, 0)]
        [TestCase("OFL-1.1", "", NoticeUnverified, 1)]
        [TestCase("OFL-1.1", "valid", ChoiceAllowed, 0)]
        [TestCase("OFL-1.1", "wrong", ChoiceDenied, 0)]
        public void UsesOnlyTheVerifiedRouteForNoticeActions(string conclusion, string inventory, ComplianceReason reason, int actions) {
            NoticeDelivery? delivery = inventory.Length == 0 ? null : new("test", true,
                new Dictionary<string, string> {
                    ["notes/NOTICE"] = inventory == "valid" ? Fixtures.NoticeDigest : new string('f', 64)
                });
            var result = Analyze(Document(Pair(Id(conclusion), "OFL-1.1 OR MIT")), context: new() { Delivery = delivery });
            var evaluation = result.Report.Findings[0].Evaluation;
            Assert.That(evaluation.Finding.Reason, Is.EqualTo(reason));
            Assert.That(evaluation.GetActionSummary().CurrentActions, Has.Length.EqualTo(actions));
            Assert.That(evaluation.GetActionSummary().BranchConditions, Is.Empty);
            if(actions != 0) {
                Assert.That(evaluation.GetActionSummary().CurrentActions[0].Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
                Assert.That(result.Evidence[0].ActionSourcePointer, Is.EqualTo(Observed));
            }
        }
        [TestCase("\"evidence\":{\"licenses\":[null]}", WrongField)]
        [TestCase("\"evidence\":null", WrongField)]
        [TestCase("\"evidence\":{\"licenses\":[{\"expression\":\"MIT OR\"}]}", SourceConflict)]
        [TestCase("\"evidence\":{\"licenses\":[{\"expression\":\"MIT\"},{\"license\":{\"id\":\"MIT\"}}]}", MultipleEntries)]
        [TestCase("\"evidence\":{\"licenses\":[{\"expression\":\"MIT OR GPL-3.0-only\",\"acknowledgement\":\"concluded\"}]}", SourceConflict)]
        [TestCase("\"evidence\":{\"licenses\":[{\"expression\":\"MIT OR GPL-3.0-only\",\"license\":{\"acknowledgement\":\"declared\"}}]}",
            SourceConflict)]
        [TestCase("\"evidence\":{}", ListedAllow)]
        public void RejectsUnusableObservedEvidenceWithoutInventingAProof(string observation, ComplianceReason reason) {
            string json = Document("\"licenses\":[" + Id("MIT") + "]," + observation);
            var result = Analyze(json);
            Assert.That(result.Evidence[0].Conclusion, Is.Null);
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(reason));
            if(observation == "\"evidence\":{}")
                Assert.That(result.Evidence[0].Sources[1].RawValue.ValueKind, Is.EqualTo(JsonValueKind.Undefined));
            else
                Assert.That(result.Evidence[0].Sources[1].RawValue.ValueKind, Is.Not.EqualTo(JsonValueKind.Undefined));
            if(observation.Contains("MIT OR\"", StringComparison.Ordinal))
                Assert.That(result.Evidence[0].Sources[1].Evaluation.Finding.Diagnostics, Is.Not.Empty);
        }
        [TestCase("", FieldMissing)]
        [TestCase("\"licenses\":[]", NoLicenseEntries)]
        [TestCase("\"licenses\":[{\"expression\":\"\"}]", FieldEmpty)]
        [TestCase("\"licenses\":[{\"expression\":\"NONE\"}]", FieldNone)]
        [TestCase("\"licenses\":[{\"expression\":\"NOASSERTION\"}]", FieldNoassertion)]
        [TestCase("\"licenses\":[{\"expression\":\"Synthetic-Unknown-Id\"}]", UnknownId)]
        [TestCase("\"licenses\":[{\"expression\":\"MIT OR\"}]", InvalidSyntax)]
        [TestCase("\"licenses\":[{\"license\":{\"name\":\"SEE LICENSE IN license.md\"}}]", FileOnly)]
        public void PreservesOrdinaryFieldOutcomes(string component, ComplianceReason expected) {
            var result = Analyze(Document(component));
            Assert.That(result.IsComplete, Is.True);
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(expected));
            Assert.That(result.Evidence[0].Conclusion, Is.Null);
        }
        [Test]
        public void LaterPresenceSurvivesEarlierConflictInvalidSelectionAndExhaustion() {
            string longText = new string('a', 250);
            string component = Pair(Id("MIT"), "Apache-2.0", extra:
                "," + Expression(longText, null) + "," + Id("MIT OR GPL-3.0-only", null));
            var result = Analyze(Document(component + "},{\"licenses\":[" + Id("MIT") + "]"), context: new() { Profile = "ban" },
                occurrenceOptions: occurrence => occurrence.Pointer == "/components/0" ?
                    new() { Selection = new(Observed, new(Declaration, [new(0, 19, 0)])) } : null);
            var details = result.Evidence[0];
            Assert.That(result.IsComplete, Is.False);
            Assert.That(details.EffectiveCause.Pointer, Is.EqualTo("/components/0/evidence/licenses/2/license/id"));
            Assert.That(details.EffectiveCause.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            Assert.That(details.EffectiveCause.Finding.Span?.Start, Is.EqualTo(7));
            Assert.That(details.Sources[3].Evaluation.Finding.Reason, Is.EqualTo(WrongField));
            Assert.That(details.Causes.Select(cause => cause.Finding.Reason),
                Does.Contain(SelectionMismatch).And.Contain(SourceConflict).And.Contain(LimitExceeded).And.Contain(WrongField));
            Assert.That(result.Report.Findings[0].Evaluation.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(result.Report.Findings[1].Evaluation.Finding.Reason, Is.EqualTo(ListedAllow));
        }
        [Test]
        public void ScansEveryReadableSlotInAMalformedEntryAndInMultiplePrimaryEntries() {
            const string component = """
                "licenses":[{"expression":"MIT","license":{"id":"GPL-3.0-only","name":"readme.md"}},
                            {"expression":"GPL-3.0-only OR GPL-3.0-only"}]
                """;
            var result = Analyze(Document(component), context: new() { Profile = "ban" });
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ProhibitedPresence));
            const string repeated = "/components/0/licenses/1/expression";
            var hits = result.Evidence[0].Causes.Where(cause => cause.ProhibitedTerm != null)
                .Select(cause => (cause.Pointer, cause.Finding.Span!.Value.Start));
            Assert.That(hits, Is.EqualTo(new[] { (Primary, 0), (repeated, 0), (repeated, 16) }));
            Assert.That(result.Evidence[0].Causes.Select(cause => cause.Finding.Reason), Does.Contain(MultipleEntries));
        }
        [Test]
        public void UsesRegisteredNamesForPresenceWithoutMiningUrlsOrFiles() {
            const string settings = """
                {"schemaVersion":2,"verifyConclusions":true,"id":"names","allow":["MIT"],
                 "profiles":{"default":["GPL-3.0-only"]},
                 "namedLicenses":[{"names":["Synthetic strong terms"],"license":"GPL-3.0-only"}]}
                """;
            const string prefix = """
                "licenses":[{"license":{"id":"MIT","url":"https://example.invalid/GPL-3.0-only"}}],
                "evidence":{"licenses":[{"license":{"name":"GPL-3.0-only.md","url":"https://example.invalid/GPL-3.0-only"}}
                """;
            var policy = Fixtures.Policy(settings);
            var file = Analyze(Document(prefix + "]}"), policy);
            Assert.That(file.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ListedAllow));
            const string named = """,{"license":{"name":"Synthetic strong terms"}}]}""";
            var banned = Analyze(Document(prefix + named), policy);
            Assert.That(banned.Evidence[0].EffectiveCause.ProhibitedTerm, Is.EqualTo("GPL-3.0-only"));
            Assert.That(banned.Evidence[0].EffectiveCause.Pointer, Is.EqualTo("/components/0/evidence/licenses/1/license/name"));
            Assert.That(banned.Evidence[0].EffectiveCause.Finding.AliasTarget, Is.EqualTo("GPL-3.0-only"));
        }
        [Test]
        public void SkipsOversizedFieldsButUsesRemainingCharacterCreditAndTracksEntryTruncation() {
            string component = Pair(Id("MIT"), Declaration, extra: "," + Expression(new string('a', 100), null)
                + "," + Id("GPL-3.0-only", null));
            string json = Document(component);
            var character = Analyze(json, context: new() { Profile = "ban" }, limits: new() { MaxLicenseEvidenceCharacters = 34 });
            Assert.That(character.Evidence[0].Coverage.FirstSkippedPointer, Is.EqualTo("/components/0/evidence/licenses/1/expression"));
            Assert.That(character.Evidence[0].Causes.Count(cause => cause.ProhibitedTerm is not null), Is.EqualTo(2));
            Assert.That(character.Evidence[0].Conclusion, Is.Null);
            Assert.That(character.IsComplete, Is.False);
            Assert.That(character.Report.Findings[0].ObservedLicenses.GetArrayLength(), Is.EqualTo(3));
            var entries = Analyze(json, limits: new() { MaxLicenseEvidenceEntries = 2 });
            Assert.That(entries.IsComplete, Is.False);
            Assert.That(entries.Evidence[0].Coverage.FirstSkippedPointer, Is.EqualTo("/components/0/evidence/licenses/1"));
            Assert.That(entries.Evidence[0].Sources, Has.Length.EqualTo(2));
            Assert.That(entries.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
            var bounded = Analyze(Document(Pair(Id("MIT"), Declaration)),
                limits: new() { MaxLicenseEvidenceEntries = 2, MaxLicenseEvidenceCharacters = 22 });
            Assert.That(bounded.IsComplete, Is.True);
            Assert.That(bounded.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ChoiceAllowed));
        }
        [TestCase(31, false)]
        [TestCase(32, true)]
        public void BudgetsAndActionSpansUseDecodedUtf16InsteadOfJsonText(int characters, bool complete) {
            const string json = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{
                  "licenses":[{"license":{"id":"OFL-1.1","acknowledgement":"concluded"}}],
                  "evidence":{"licenses":[
                    {"expression":"\u0020\r\n(MIT OR \u004fFL-1.1)","acknowledgement":"declared"},
                    {"license":{"name":"\uD83D\uDCC4.txt"}}
                  ]}
                }]}
                """;
            const string filePointer = "/components/0/evidence/licenses/1/license/name";
            var report = Analyze(json, options: new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection },
                limits: new() { MaxLicenseEvidenceCharacters = characters });
            var evidence = report.Evidence.Single();
            var declaration = evidence.Sources.Single(source => source.Pointer == Observed);
            Assert.That(declaration.RawValue.GetString(), Is.EqualTo(" \r\n(MIT OR OFL-1.1)"));
            Assert.That(declaration.RawValue.GetRawText(), Is.EqualTo("\"\\u0020\\r\\n(MIT OR \\u004fFL-1.1)\""));
            var rawFile = report.Report.Findings.Single().ObservedLicenses[1].GetProperty("license").GetProperty("name");
            Assert.That(rawFile.GetString(), Is.EqualTo("\U0001F4C4.txt"));
            Assert.That(evidence.Coverage.IsComplete, Is.EqualTo(complete));
            Assert.That(evidence.Coverage.FirstSkippedPointer, Is.EqualTo(complete ? null : filePointer));
            Assert.That(evidence.Coverage.Limits, Has.Length.EqualTo(complete ? 0 : 1));
            Assert.That(report.IsComplete, Is.EqualTo(complete));
            if(!complete) {
                Assert.That(evidence.Sources.Select(source => source.Pointer), Is.EqualTo(new[] { Primary, Observed }));
                Assert.That(evidence.Conclusion, Is.Null);
                Assert.That(evidence.EffectiveCause.Pointer, Is.EqualTo(filePointer));
                Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(LimitExceeded));
                AssertNoAdvice(report);
                return;
            }
            var file = evidence.Sources.Single(source => source.Pointer == filePointer);
            Assert.That(file.Evaluation.Finding.Reason, Is.EqualTo(FileOnly));
            Assert.That(evidence.Conclusion!.Comparison.InferredSelection!.Selections.Selections,
                Is.EqualTo(new[] { new OrSelection(4, 14, 1) }));
            Assert.That(evidence.ActionSourcePointer, Is.EqualTo(Observed));
            var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report);
            var action = aggregate.Summary.Policies.Single().Actions.Single().Current.Single();
            Assert.That(action.Occurrence.Evidence, Is.SameAs(evidence));
            Assert.That((action.Action.Kind, action.Action.Span?.Start, action.Action.Span?.Length),
                Is.EqualTo((ComplianceActionKind.VerifyNotice, 11, 7)));
        }
        [Test]
        public void AppliesDocumentEntryBudgetAcrossOccurrencesWithoutDroppingRawLicenses() {
            string component = Pair(Id("MIT"), Declaration);
            var result = Analyze(Document(component + "},{" + component), limits: new() { MaxLicenseEvidenceEntries = 2 });
            Assert.That(result.Evidence[0].Coverage.IsComplete, Is.True);
            Assert.That(result.Evidence[1].Coverage.FirstSkippedPointer, Is.EqualTo("/components/1/licenses/0"));
            Assert.That(result.Report.Findings[1].Evaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
            Assert.That(result.Report.Findings[1].Declaration[0].GetProperty("license").GetProperty("id").GetString(), Is.EqualTo("MIT"));
            Assert.That(result.IsComplete, Is.False);
        }
        [TestCase(false)]
        [TestCase(true)]
        public void IncompleteEvidenceCannotVerifyAConclusionOrOfferAdvice(bool nativeLimit) {
            string extra = "," + Expression(new string('x', 201), null);
            string json = Document(Pair(Id("MIT"), Declaration, extra));
            var limits = new ComplianceLimits { MaxLicenseEvidenceEntries = nativeLimit ? 3 : 2 };
            var result = Analyze(json, limits: limits);
            var evaluation = result.Report.Findings[0].Evaluation;
            var evidence = result.Evidence[0];
            Assert.That(result.IsComplete, Is.False);
            Assert.That(evidence.Coverage.IsComplete, Is.False);
            Assert.That(evidence.Conclusion, Is.Null);
            Assert.That(evidence.Sources[0].Evaluation.Finding.Decision, Is.EqualTo(Allow));
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo((Unknown, LimitExceeded)));
            Assert.That(evidence.ActionSourcePointer, Is.Null);
            Assert.That(evaluation.GetActionSummary().CurrentActions, Is.Empty);
            Assert.That(evaluation.GetActionSummary().BranchConditions, Is.Empty);
        }
        [TestCase(SpdxParseLimitKind.InputLength)]
        [TestCase(SpdxParseLimitKind.IdentifierLength)]
        [TestCase(SpdxParseLimitKind.Tokens)]
        [TestCase(SpdxParseLimitKind.Nodes)]
        [TestCase(SpdxParseLimitKind.ParenthesisDepth)]
        public void LeavesNativeLimitsLocalAndContinuesPastTheFailedOccurrence(SpdxParseLimitKind kind) {
            string term = new string('(', 64) + "MIT" + new string(')', 64);
            string over = kind switch {
                SpdxParseLimitKind.InputLength => new string(' ', 198) + "MIT",
                SpdxParseLimitKind.IdentifierLength => "LicenseRef-" + new string('a', 257),
                SpdxParseLimitKind.Tokens => string.Join(" OR ", Enumerable.Repeat("M+", 5_500)),
                SpdxParseLimitKind.Nodes => string.Join(" OR ", Enumerable.Repeat("M", 8_192)),
                _ => "(" + term + ")"
            };
            string json = Document(Pair(Id("MIT"), over) + "},{" + Pair(Id("MIT"), term));
            var policy = Policy(kind == SpdxParseLimitKind.InputLength ? 200 : 65_536);
            var result = Analyze(json, policy);
            Assert.That(result.IsComplete, Is.False);
            Assert.That(result.Evidence[0].Conclusion, Is.Null);
            Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(LimitExceeded));
            var cause = result.Evidence[0].Causes.Single(item => item.Finding.Reason == LimitExceeded);
            var measured = cause.Finding.Diagnostics.Single().Limit!;
            Assert.That(cause.Pointer, Is.EqualTo(Observed));
            Assert.That(measured.Kind, Is.EqualTo(kind));
            Assert.That(result.Evidence[1].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.OriginalExpressions));
            Assert.That(result.Report.Findings[1].Evaluation.Finding.Reason, Is.EqualTo(ListedAllow));
            var relaxed = new SpdxParseOptions { MaxIdentifierLength = 300, MaxTokens = 20_000, MaxNodes = 9_000, MaxParenthesisDepth = 65 };
            var declaration = new ComplianceExpressionSource(Observed, SpdxExpressionParser.Parse(over, relaxed).Expression!);
            var direct = ComplianceEngine.EvaluateConclusion(declaration, Source(Primary, "MIT"), policy);
            Assert.That(direct.IsComplete, Is.False);
            Assert.That(direct.EffectiveFinding.Source.Key, Is.EqualTo(Observed));
            Assert.That(direct.EffectiveFinding.Finding.Reason, Is.EqualTo(LimitExceeded));
            var checkedLimit = direct.EffectiveFinding.Finding.Diagnostics.Single().Limit!;
            Assert.That((checkedLimit.Kind, checkedLimit.Limit), Is.EqualTo((kind, measured.Limit)));
        }
        [Test]
        public void KeepsRepeatedPackageOccurrencesAndTheirSelectionsSeparate() {
            const string package = "\"purl\":\"pkg:nuget/Sample.Library@1.0.0\",";
            string child = package + Pair(Id("GPL-3.0-only"), Declaration);
            string parent = package + Pair(Id("MIT"), Declaration) + $$""","components":[{ {{child}} }]""";
            string json = $$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{ {{parent}} }],
                 "metadata":{"tools":{"components":[{"purl":"pkg:nuget/Sample.Library@1.0.0"}]} } }
                """;
            var result = Analyze(json, occurrenceOptions: occurrence => occurrence.Role == ComponentRole.Component ? new() {
                Selection = new(Observed, new(Declaration, [new(0, 19, 0)]))
            } : null);
            Assert.That(result.Report.Findings.Select(item => item.Component.Role),
                Is.EqualTo(new[] { ComponentRole.Component, ComponentRole.Nested, ComponentRole.Tool }));
            Assert.That(result.Report.Findings.Select(item => item.Evaluation.Finding.Reason),
                Is.EqualTo(new[] { ChoiceAllowed, ChoiceDenied, FieldMissing }));
            Assert.That(result.Evidence[0].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.SuppliedSelection));
            Assert.That(result.Evidence[1].Conclusion!.Comparison.InferredSelection!.SourceKey,
                Is.EqualTo("/components/0/components/0/evidence/licenses/0/expression"));
            Assert.That(result.Evidence[1].RequestedSelection, Is.Null);
            Assert.That(result.Evidence[2].Sources[0].RawValue.ValueKind, Is.EqualTo(JsonValueKind.Undefined));
        }
        [TestCase("https://spdx.org/licenses/MIT.html", "Reviewed", "default", CorrectionStatus.Verified, ListedAllow)]
        [TestCase("https://spdx.org/licenses/MIT.html", "Reviewed", "ban", CorrectionStatus.Verified, ProhibitedPresence)]
        [TestCase("https://spdx.org/licenses/MIT.html", "Wrong", "default", CorrectionStatus.InvalidProvenance, CorrectionMismatch)]
        [TestCase("https://example.invalid/", "Reviewed", "default", CorrectionStatus.LicenseMismatch, CorrectionMismatch)]
        public void KeepsPinnedCorrectionsIndependent(string url, string source, string profile, CorrectionStatus expected,
            ComplianceReason reason) {
            const string catalog = """
                [{"id":"synthetic","artifactKind":"nuget","packageId":"Sample.Library","versionRange":"[1.0.0]",
                 "license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}]
                """;
            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(catalog)));
            string settings = $$"""
                {"schemaVersion":2,"id":"correction","verifyConclusions":true,"allow":["MIT"],"profiles":{"ban":["MIT"]},
                 "correctionProperties":{"id":"example.correction.id","source":"example.correction.source"},
                 "correctionCatalog":{"sha256":"{{digest}}","source":"Reviewed"} }
                """;
            using(var catalogStream = Fixtures.Json(catalog)) {
                var policy = Fixtures.Policy(settings, catalogStream);
                string json = Document($$"""
                    "name":"Sample.Library","version":"1.0.0","purl":"pkg:nuget/Sample.Library@1.0.0",
                    "properties":[{"name":"example.correction.id","value":"synthetic"},{"name":"example.correction.source","value":"{{source}}"}],
                    "licenses":[{"license":{"id":"MIT","url":"{{url}}","acknowledgement":"concluded"} }],
                    "evidence":{"licenses":[{"license":{"name":"License.md","acknowledgement":"declared"} }]}
                    """);
                var report = Analyze(json, policy, context: new() { Profile = profile });
                Assert.That(report.Report.Findings[0].Correction!.Status, Is.EqualTo(expected));
                Assert.That(report.Report.Findings[0].Correction!.CatalogSha256, Is.EqualTo(digest));
                Assert.That(report.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(reason));
                Assert.That(report.Evidence[0].Conclusion, Is.Null);
                Assert.That(report.Evidence[0].Sources[1].Evaluation.Finding.Reason, Is.EqualTo(FileOnly));
                catalogStream.Position = 0;
                var error = Assert.Throws<CompliancePolicyException>(() =>
                    Fixtures.Policy(settings.Replace(digest, new string('0', 64), StringComparison.Ordinal), catalogStream));
                Assert.That(error!.Error, Is.EqualTo(CompliancePolicyError.CatalogPinMismatch));
            }
        }
        [Test]
        public void SharesNoPerOccurrenceStateAndPropagatesCancellation() {
            string json = Document(Pair(Id("MIT"), Declaration));
            var policy = Policy();
            Parallel.For(0, 48, index => {
                bool strict = index % 2 == 0;
                var result = Analyze(json, policy, context: new() { Profile = strict ? "ban" : "default" });
                Assert.That(result.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(strict ? ProhibitedPresence : ChoiceAllowed));
                Assert.That(result.Evidence[0].Conclusion!.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            });
            using(var stream = Fixtures.Json(json))
            using(var cancellation = new CancellationTokenSource()) {
                var error = Assert.Throws<OperationCanceledException>(() => CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy,
                    optionsForComponent: _ => {
                        cancellation.Cancel();
                        return null;
                    }, cancellationToken: cancellation.Token));
                Assert.That(error!.CancellationToken, Is.EqualTo(cancellation.Token));
                Assert.That(stream.CanRead, Is.True);
            }
        }
        [Test]
        public void HandlesLongFlatMatchesAndManyIndependentChoices() {
            string repeated = string.Join(" OR ", Enumerable.Repeat("MIT", 2048));
            var ambiguous = Analyze(Document(Pair(Id("MIT"), repeated)), Policy(32_000));
            Assert.That(ambiguous.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.AmbiguousSelection));
            Assert.That(ambiguous.IsComplete, Is.True);
            const string group = "(MIT OR Apache-2.0)";
            string original = string.Join(" AND ", Enumerable.Repeat(group, 512));
            string conclusion = string.Join(" AND ", Enumerable.Repeat("MIT", 512));
            var entries = Enumerable.Range(0, 512).Select(i => new OrSelection(1 + i * 24, 17, 0));
            var bound = Analyze(Document(Pair(Expression(conclusion, "concluded"), original)), Policy(32_000),
                occurrenceOptions: _ => new() { Selection = new(Observed, new(original, entries)) });
            Assert.That(bound.IsComplete, Is.True);
            Assert.That(bound.Evidence[0].Conclusion!.Comparison.Relationship, Is.EqualTo(ConclusionRelationship.ExplicitSelection));
            Assert.That(bound.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(AndAllAllowed));
        }
        static CompliancePolicy Policy(int maxCharacters = 200) {
            return Fixtures.Policy($$"""
                {"schemaVersion":2,"verifyConclusions":true,"id":"choices","allow":["MIT","Apache-2.0"],"deny":["GPL-2.0-only","GPL-3.0-only"],
                 "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],"preferredLicenses":["MIT"],
                 "profiles":{"ban":["GPL-3.0-only"]},"maxExpressionCharacters":{{maxCharacters}},
                 "notice":{"license":"OFL-1.1","file":"notes/NOTICE","sha256":"{{Fixtures.NoticeDigest}}"} }
                """);
        }
        static CompliancePolicy CorrectionPolicy(bool verify = false, int schema = 2) {
            const string catalog = """
                [{"id":"synthetic","artifactKind":"nuget","packageId":"Sample.Library","versionRange":"[1.0.0]",
                   "license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}]
                """;
            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(catalog)));
            string verification = verify ? ",\"verifyConclusions\":true" : "";
            string settings = $$"""
                {"schemaVersion":{{schema}},"id":"correction"{{verification}},
                 "allow":["MIT","Apache-2.0"],"deny":["GPL-3.0-only"],
                 "notice":{"license":"OFL-1.1","file":"notes/NOTICE","sha256":"{{Fixtures.NoticeDigest}}"},
                 "correctionProperties":{"id":"example.correction.id","source":"example.correction.source"},
                 "correctionCatalog":{"sha256":"{{digest}}","source":"Reviewed"} }
                """;
            using(var catalogStream = Fixtures.Json(catalog)) {
                return Fixtures.Policy(settings, catalogStream);
            }
        }
        static ComplianceExpressionSource Source(string key, string text) {
            return new(key, SpdxExpressionParser.Parse(text).Expression!);
        }
        static CycloneDxDetailedReport AnalyzeWithEntryLimit(string json, int entries, string key, OrSelectionSet batch,
            ComplianceReason reason) {
            var selection = new ConclusionSelection(key, batch);
            var report = Analyze(json, limits: new() { MaxLicenseEvidenceEntries = entries },
                occurrenceOptions: _ => new() { Selection = selection });
            var evidence = report.Evidence.Single();
            Assert.That(report.IsComplete, Is.False);
            Assert.That(evidence.RequestedSelection, Is.SameAs(selection));
            Assert.That(evidence.Conclusion, Is.Null);
            Assert.That(evidence.EffectiveCause.Finding.Reason, Is.EqualTo(reason));
            Assert.That(evidence.Causes.Count(cause => cause.Finding.Reason == SelectionMismatch),
                Is.EqualTo(reason == SelectionMismatch ? 1 : 0));
            Assert.That(evidence.Causes.Any(cause => cause.Finding.Reason == LimitExceeded), Is.True);
            AssertNoAdvice(report);
            return report;
        }
        static void AssertNoAdvice(CycloneDxDetailedReport report) {
            var evaluation = report.Report.Findings.Single().Evaluation;
            var actions = evaluation.GetActionSummary();
            Assert.That(actions.CurrentActions, Is.Empty);
            Assert.That(actions.BranchConditions, Is.Empty);
            Assert.That(evaluation.ActionSourceKey, Is.Null);
            Assert.That(report.Evidence.Single().ActionSourcePointer, Is.Null);
            Assert.That(ComplianceAggregator.AggregateCycloneDx(report.Report).Summary.Policies.Single().Actions, Is.Empty);
            Assert.That(ComplianceAggregator.AggregateDetailedCycloneDx(report).Summary.Policies.Single().Actions, Is.Empty);
        }
        static CycloneDxDetailedReport Analyze(string json, CompliancePolicy? policy = null, CycloneDxEvidenceOptions? options = null,
            ComplianceContext? context = null, ComplianceLimits? limits = null,
            Func<ComponentOccurrence, CycloneDxOccurrenceOptions?>? occurrenceOptions = null) {
            byte[] original = Encoding.UTF8.GetBytes(json);
            using(var stream = new MemoryStream(original)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy ?? Policy(), options, context, limits,
                    optionsForComponent: occurrenceOptions);
                Assert.That(stream.CanRead, Is.True);
                Assert.That(original, Is.EqualTo(Encoding.UTF8.GetBytes(json)));
                return report;
            }
        }
        static string Document(string properties) {
            return $$"""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{ {{properties}} }]}""";
        }
        static string Pair(string concluded, string declared, string extra = "") {
            return "\"licenses\":[" + concluded + "],\"evidence\":{\"licenses\":[" + Expression(declared, "declared") + extra + "]}";
        }
        static string Id(string term, string? acknowledgement = "concluded") {
            string field = JsonSerializer.Serialize(term);
            string ack = Ack(acknowledgement);
            return $$"""{"license":{"id":{{field}}{{ack}}} }""";
        }
        static string Expression(string term, string? acknowledgement) {
            string field = JsonSerializer.Serialize(term);
            string ack = Ack(acknowledgement);
            return $$"""{"expression":{{field}}{{ack}}}""";
        }
        static string Ack(string? acknowledgement) {
            return acknowledgement is null ? "" : ",\"acknowledgement\":" + JsonSerializer.Serialize(acknowledgement);
        }
    }
}
