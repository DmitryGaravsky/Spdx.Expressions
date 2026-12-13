using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using NUnit.Framework;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class NamedLicenseEvaluationTests {
        [TestCase("Reviewed Name", Allow, ListedAllow, "MIT")]
        [TestCase("reviewed name", Allow, ListedAllow, "Apache-2.0")]
        [TestCase("REVIEWED NAME", Review, NamedTerms, null)]
        [TestCase(" Reviewed Name ", Review, NamedTerms, null)]
        [TestCase("LICENSE.md", Review, FileOnly, null)]
        [TestCase("Unclassified Name", Review, OwnershipUnconfirmed, null)]
        public void UsesExactObservedNamesAndKeepsFileReferencesOpaque(string name, ComplianceDecision decision,
            ComplianceReason reason, string? target) {
            var policy = Fixtures.Policy("""
                {"schemaVersion":1,"id":"named-rules","allow":["MIT","Apache-2.0"],"namedLicenses":[
                    {"names":["Reviewed Name","LICENSE.md"],"license":"mit"},
                    {"names":["reviewed name"],"license":"Apache-2.0"},
                    {"names":["Unclassified Name"]}]}
                """);
            string declaration = $$""" "licenses":[{"license":{"name":{{JsonSerializer.Serialize(name)}} } }] """;
            var evaluation = CycloneDxTests.AnalyzeComponent(declaration, policy).Findings.Single().Evaluation;
            Assert.That((evaluation.Finding.Decision, evaluation.Finding.Reason), Is.EqualTo((decision, reason)));
            Assert.That(evaluation.SourceText, Is.EqualTo(name));
            Assert.That(evaluation.Finding.AliasTarget, Is.EqualTo(target));
        }
        [TestCase("Owner Alias", false, Review, OwnershipUnconfirmed)]
        [TestCase("Owner Alias", true, Allow, OwnershipConfirmed)]
        [TestCase("Separate Owner Rule", true, Review, SourceConflict)]
        public void SharesGroupIdentityAcrossNamesAndRequiresIndependentOwnership(string observation, bool verified,
            ComplianceDecision decision, ComplianceReason reason) {
            const string purl = "pkg:nuget/Sample@1.2.3";
            var policy = Fixtures.Policy("""
                {"schemaVersion":1,"id":"owners","namedLicenses":[
                    {"names":["Owner Terms","Owner Alias"],"owner":"Example Owner"},
                    {"names":["Separate Owner Rule"],"owner":"Example Owner"}]}
                """);
            string document = $$$"""
                "name":"Sample","version":"1.2.3","purl":"{{{purl}}}",
                "licenses":[{"license":{"name":"Owner Terms"}}],
                "evidence":{"licenses":[{"license":{"name":"{{{observation}}}"}}]}
                """;
            var context = new ComplianceContext {
                Ownership = verified ? new(new Dictionary<string, string> { [purl] = "Example Owner" }) : null
            };
            var finding = CycloneDxTests.AnalyzeComponent(document, policy, context).Findings.Single().Evaluation.Finding;
            Assert.That((finding.Decision, finding.Reason), Is.EqualTo((decision, reason)));
            if(reason == SourceConflict)
                Assert.That(finding.ConflictingObservations, Is.EqualTo(new[] { observation }));
        }
        [Test]
        public void PreservesMappedNoticePresenceConflictCoverageAndReplay() {
            const string originalTerm = "GPL-2.0";
            const string effectiveTerm = "OFL-1.1";
            const string name = "Reviewed Terms";
            const string namedPointer = "/components/0/licenses/0/license/name";
            const string observationPointer = "/components/0/evidence/licenses/0/license/name";
            const string replayPointer = "/components/1/evidence/licenses/0/expression";
            const string expression = "OFL-1.1 OR MIT";
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":2,"id":"named-actions","allow":["MIT"],"profiles":{"strict":["OFL-1.1"]},
                 "termAliases":{"GPL-2.0":"OFL-1.1"},
                 "notice":{"license":"OFL-1.1","file":"notes/NOTICE","sha256":"{{Fixtures.NoticeDigest}}"},
                 "namedLicenses":[{"names":["Reviewed Terms","Same Group"],"license":"gpl-2.0"},
                                  {"names":["Separate Mapping"],"license":"GPL-2.0"}]}
                """);
            const string document = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                  {"licenses":[{"license":{"name":"Reviewed Terms"}}],
                   "evidence":{"licenses":[{"license":{"name":"Same Group"}}]}},
                  {"licenses":[{"license":{"id":"OFL-1.1","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"OFL-1.1 OR MIT","acknowledgement":"declared"}]}}]}
                """;
            const string conflictName = "Separate Mapping";
            Assert.That(policy.GetNamedLicenseRules().Length, Is.EqualTo(2));
            var complete = Analyze(document, policy);
            var named = complete.Report.Findings[0].Evaluation;
            var replay = complete.Report.Findings[1].Evaluation;
            var conclusion = complete.Evidence[1].Conclusion!;
            Assert.That(complete.IsComplete, Is.True);
            Assert.That(complete.Evidence[0].Coverage.IsComplete, Is.True);
            Assert.That((named.Finding.Decision, named.Finding.Reason), Is.EqualTo((Conditional, NoticeUnverified)));
            Assert.That(named.SourceText, Is.EqualTo(name));
            Assert.That(named.Finding.AliasTarget, Is.EqualTo(originalTerm));
            Assert.That(named.Finding.TermAlias!.EffectiveTerm, Is.EqualTo(effectiveTerm));
            Assert.That(complete.Evidence[0].Sources.Select(source => source.Pointer), Is.EqualTo(new[] { namedPointer, observationPointer }));
            Assert.That(named.ActionSourceKey, Is.EqualTo(namedPointer));
            Assert.That(named.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
            Assert.That(conclusion.Agreement, Is.EqualTo(ConclusionAgreement.InferredSelection));
            Assert.That(conclusion.Comparison!.InferredSelection!.SourceKey, Is.EqualTo(replayPointer));
            Assert.That(conclusion.Comparison.InferredSelection.Selections.SourceText, Is.EqualTo(expression));
            Assert.That(conclusion.Comparison.InferredSelection.Selections.Selections, Is.EqualTo(new[] { new OrSelection(0, 14, 0) }));
            Assert.That(conclusion.ReplayEvaluation!.Finding.Decision, Is.EqualTo(Conditional));
            Assert.That(replay.ActionSourceKey, Is.EqualTo(replayPointer));
            Assert.That(replay.GetActionSummary().CurrentActions.Single().Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
            // Separate rules stay distinct even when their evaluated license terms agree.
            string conflictDocument = document.Replace("Same Group", conflictName, StringComparison.Ordinal);
            var conflicting = Analyze(conflictDocument, policy);
            var conflict = conflicting.Report.Findings[0].Evaluation;
            Assert.That(conflict.Finding.Reason, Is.EqualTo(SourceConflict));
            Assert.That(conflict.Finding.ConflictingObservations, Is.EqualTo(new[] { conflictName }));
            Assert.That(conflicting.Evidence[0].EffectiveCause.Pointer, Is.EqualTo(observationPointer));
            Assert.That(conflict.AreActionsSuppressed, Is.True);
            Assert.That(conflict.ActionSourceKey, Is.Null);
            var banned = Analyze(conflictDocument, policy, new() { Profile = "strict" });
            var presence = banned.Evidence[0].EffectiveCause;
            Assert.That((presence.Pointer, presence.ProhibitedTerm), Is.EqualTo((namedPointer, effectiveTerm)));
            Assert.That((presence.Finding.Decision, presence.Finding.Reason), Is.EqualTo((Deny, ProhibitedPresence)));
            Assert.That(presence.Finding.AliasTarget, Is.EqualTo(originalTerm));
            Assert.That(banned.Report.Findings[0].Evaluation.GetActionSummary().CurrentActions, Is.Empty);
            var incomplete = Analyze(document, policy, limits: new() { MaxLicenseEvidenceEntries = 1 });
            Assert.That(incomplete.IsComplete, Is.False);
            Assert.That(incomplete.Evidence[0].Coverage.FirstSkippedPointer, Is.EqualTo("/components/0/evidence/licenses/0"));
            Assert.That(incomplete.Report.Findings[0].Evaluation.AreActionsSuppressed, Is.True);
            Assert.That(incomplete.Evidence[1].Conclusion, Is.Null);
        }
        static CycloneDxDetailedReport Analyze(string document, CompliancePolicy policy, ComplianceContext? context = null,
            ComplianceLimits? limits = null) {
            using(var stream = Fixtures.Json(document)) {
                return CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy, new() {
                    ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection,
                    CheckAllEvidencePresence = true
                }, context, limits);
            }
        }
    }
}
