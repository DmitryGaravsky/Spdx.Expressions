using System;
using System.Linq;
using System.Threading;
using NUnit.Framework;
using static Spdx.Compliance.Tests.ConclusionComparisonTests;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class AggregationTests {
        const string PolicyJson = """
            {"id":"summary","schemaVersion":2,"allow":["MIT","Apache-2.0","BSD-3-Clause"],
             "profiles":{"restricted":{"allow":["BSD-3-Clause"],"deny":["MIT"],"notices":[]}},
             "notices":[{"terms":["Apache-2.0","BSD-3-Clause"],"file":"NOTICE",
                "sha256":"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"}]}
            """;
        const string Document = """
            {"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{
               "component":{"type":"application","licenses":[{"license":{"id":"MIT"}}]},
               "tools":{"components":[{"type":"application","licenses":[{"license":{"id":"MIT"}}],
                 "components":[{"type":"file"}]}]}},
             "components":[
               {"purl":"pkg:generic/example@1","licenses":[{"license":{"id":"MIT"}}],
                "components":[{"type":"file","licenses":[{"license":{"id":"MIT"}}]}]},
               {"purl":"pkg:generic/example@1","licenses":[{"license":{"id":"MIT"}}]}]}
            """;
        [Test]
        public void GroupsByExactPolicyRequestedAndEffectiveProfilesAndOutcome() {
            var first = Fixtures.Policy(PolicyJson);
            var second = Fixtures.Policy(PolicyJson + "\n");
            var allowed = ComplianceEngine.Evaluate("MIT", first);
            var denied = ComplianceEngine.Evaluate("MIT", first, new() { Profile = "restricted" });
            var unknown = ComplianceEngine.Evaluate("MIT", first, new() { Profile = "missing" });
            var open = ComplianceEngine.Evaluate("MIT OR Apache-2.0", first);
            var otherBytes = ComplianceEngine.Evaluate("MIT", second);
            var result = ComplianceAggregator.Aggregate([
                new("checked:0", allowed), new("checked:1", denied), new("checked:2", unknown),
                new("checked:3", otherBytes), new("checked:4", open), new("checked:5", allowed)
            ], include: item => item.Source != "checked:5");
            Assert.That(result.IsComplete, Is.True);
            Assert.That(result.TotalOccurrenceCount, Is.EqualTo(6));
            Assert.That(result.Included.Select(item => item.Source), Is.EqualTo(new[] { "checked:0", "checked:1", "checked:2", "checked:3", "checked:4" }));
            Assert.That(result.Excluded.Single().Source, Is.EqualTo("checked:5"));
            Assert.That(result.Policies.Select(group => group.Profile), Is.EqualTo(new[] { "default", "restricted", "missing", "default" }));
            Assert.That(result.Policies.Select(group => group.EffectiveProfile), Is.EqualTo(new[] { "default", "restricted", null, "default" }));
            Assert.That(result.Policies.Select(group => group.Policy), Is.EqualTo(new[] { first.Identity, first.Identity, first.Identity, second.Identity }));
            Assert.That(result.Policies[0].Outcomes.Select(group => group.Decision),
                Is.EqualTo(new[] { ComplianceDecision.Allow, ComplianceDecision.Conditional }));
            Assert.That(result.Policies[0].Outcomes.Select(group => group.Reason),
                Is.EqualTo(new[] { ComplianceReason.ListedAllow, ComplianceReason.ChoiceRequired }));
            Assert.That(result.Policies[0].Outcomes[0].Role, Is.Null);
            Assert.That(result.Policies[1].Outcomes.Single().Decision, Is.EqualTo(ComplianceDecision.Deny));
            Assert.That(result.Policies[2].Outcomes.Single().Reason, Is.EqualTo(ComplianceReason.ProfileUnconfigured));
        }
        [Test]
        public void CountsSharedConditionalActionsOncePerOccurrenceAndRetainsAllPaths() {
            var policy = Fixtures.Policy(PolicyJson);
            const string choice = "Apache-2.0 OR BSD-3-Clause";
            var contingent = ComplianceEngine.Evaluate(choice, policy);
            var current = ComplianceEngine.Evaluate("Apache-2.0", policy);
            var result = ComplianceAggregator.Aggregate([new("one", contingent), new("two", contingent), new("three", current)]);
            var byKind = result.Policies.Single().Actions.ToDictionary(group => group.Kind);
            Assert.That(byKind[ComplianceActionKind.RecordChoice].Current.Select(action => action.Occurrence.Source),
                Is.EqualTo(new[] { "one", "two" }));
            var notice = byKind[ComplianceActionKind.VerifyNotice];
            Assert.That(notice.Reason, Is.EqualTo(ComplianceReason.NoticeUnverified));
            Assert.That(notice.Current.Single().Occurrence.Source, Is.EqualTo("three"));
            Assert.That(notice.Current.Single().RequiredChoices, Is.Empty);
            Assert.That(notice.Contingent.Select(action => action.Occurrence.Source), Is.EqualTo(new[] { "one", "two" }));
            foreach(var occurrence in notice.Contingent) {
                Assert.That(occurrence.RequiredChoices, Is.EqualTo(new[] { new OrSelection(0, 26, 0) }));
                Assert.That(occurrence.Action.NoticeSources!.Value.SelectMany(source => source.RequiredChoices),
                    Is.EqualTo(new[] { new OrSelection(0, 26, 0), new OrSelection(0, 26, 1) }));
                Assert.That(occurrence.Action.NoticeSources!.Value.Select(source => source.Finding.Operand),
                    Is.EqualTo(new[] { "Apache-2.0", "BSD-3-Clause" }));
            }
        }
        [Test]
        public void CycloneDxFiltersByRoleAndPointerWithoutCollapsingRepeatedPurls() {
            var policy = Fixtures.Policy(PolicyJson);
            using(var document = Fixtures.Json(Document)) {
                var report = CycloneDxComplianceAnalyzer.Analyze(document, policy, contextForComponent: component =>
                    component.Pointer == "/components/1" ? new() { Profile = "restricted" } : null);
                var all = ComplianceAggregator.AggregateCycloneDx(report);
                Assert.That(all.Summary.Policies[0].Outcomes.Select(group => group.Role),
                    Is.EqualTo(new[] { ComponentRole.Root, ComponentRole.Component, ComponentRole.Nested, ComponentRole.Tool, ComponentRole.Tool }));
                var selected = ComplianceAggregator.AggregateCycloneDx(report, occurrence => occurrence.Role != ComponentRole.Tool &&
                    occurrence.Pointer != "/metadata/component");
                Assert.That(selected.Summary.TotalOccurrenceCount, Is.EqualTo(6));
                Assert.That(selected.Summary.IsComplete, Is.True);
                Assert.That(selected.Issues, Is.Empty);
                Assert.That(selected.Summary.Included.Select(item => item.Source),
                    Is.EqualTo(new[] { "/components/0", "/components/0/components/0", "/components/1" }));
                Assert.That(selected.Summary.Excluded.Select(item => item.Source),
                    Is.EqualTo(new[] { "/metadata/component", "/metadata/tools/components/0", "/metadata/tools/components/0/components/0" }));
                var repeats = selected.Summary.Included.Where(item => item.Component?.Purl == "pkg:generic/example@1").ToArray();
                Assert.That(repeats.Select(item => item.Evaluation.Finding.Decision),
                    Is.EqualTo(new[] { ComplianceDecision.Allow, ComplianceDecision.Deny }));
                var nested = selected.Summary.Policies[0].Outcomes.Single(group => group.Role == ComponentRole.Nested);
                Assert.That(nested.Occurrences.Single().Component!.Type, Is.EqualTo("file"));
            }
        }
        [Test]
        public void DetailedActionsRetainTheObservedSourcePointer() {
            var policy = Fixtures.Policy(PolicyJson);
            const string document = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{
                 "licenses":[{"license":{"id":"Apache-2.0","acknowledgement":"concluded"}}],
                 "evidence":{"licenses":[{"expression":"MIT OR Apache-2.0","acknowledgement":"declared"}]}}]}
                """;
            using(var stream = Fixtures.Json(document)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(stream, policy,
                    options: new() { ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection });
                var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report);
                var action = aggregate.Summary.Policies.Single().Actions.Single().Current.Single();
                Assert.That(action.Occurrence.Source, Is.EqualTo("/components/0"));
                Assert.That(action.Occurrence.Evidence!.ActionSourcePointer, Is.EqualTo("/components/0/evidence/licenses/0/expression"));
                Assert.That((action.Action.Span?.Start, action.Action.Span?.Length), Is.EqualTo((7, 10)));
                Assert.That(aggregate.Summary.IsComplete, Is.True);
                var copied = action.Occurrence with { };
                Assert.That(copied.Evidence, Is.SameAs(action.Occurrence.Evidence));
                var changed = copied with { Evaluation = ComplianceEngine.Evaluate("MIT", policy) };
                var moved = copied with { Source = "/components/5" };
                foreach(var occurrence in new[] { changed, moved }) {
                    Assert.That(occurrence.Component, Is.Null);
                    Assert.That(occurrence.Evidence, Is.Null);
                }
                Assert.That(ComplianceAggregator.Aggregate([changed]).Policies.Single().Actions, Is.Empty);
            }
        }
        [Test]
        public void MixedOccurrencesUseTheEffectiveConclusionAndKeepItsFullEvidence() {
            var policy = Fixtures.Policy(PolicyJson.TrimEnd()[..^1] + ",\"maxExpressionCharacters\":24}");
            var declaration = Source("declared", "MIT OR Apache-2.0");
            var conclusion = Source("concluded", "Apache-2.0");
            var accepted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                trustMode: ConclusionTrustMode.AcceptUniqueSelection);
            var audit = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
            var incomplete = ComplianceEngine.EvaluateConclusion(declaration, Source("long", "                      MIT"), policy);
            var ordinary = ComplianceEngine.Evaluate("MIT", policy);
            var sample = accepted.ToOccurrence("accepted");
            var auditSample = audit.ToOccurrence("audit");
            var replacement = sample with { Evaluation = audit.EffectiveEvaluation };
            var renamed = sample with { Source = "renamed", Evaluation = ordinary };
            var aggregate = ComplianceAggregator.Aggregate([
                new("plain", ordinary), sample with { }, auditSample, renamed,
                replacement with { Source = "replaced" }, incomplete.ToOccurrence("excluded")
            ], include: item => item.Source != "excluded");
            Assert.That(aggregate.IsComplete, Is.False);
            Assert.That(aggregate.TotalOccurrenceCount, Is.EqualTo(6));
            Assert.That(aggregate.Excluded.Single().Conclusion, Is.SameAs(incomplete));
            Assert.That(aggregate.Excluded.Single().Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.LimitExceeded));
            Assert.That(aggregate.Included[1].Conclusion, Is.SameAs(accepted));
            Assert.That(aggregate.Included[2].Conclusion, Is.SameAs(audit));
            Assert.That(aggregate.Included[3].Conclusion, Is.Null);
            Assert.That(aggregate.Included[4].Conclusion, Is.Null);
            Assert.That(replacement.Conclusion, Is.Null);
            Assert.That((sample with { Source = "other" }).Conclusion, Is.Null);
            Assert.That(accepted.Comparison.Declaration, Is.SameAs(declaration));
            Assert.That(accepted.Comparison.Conclusion, Is.SameAs(conclusion));
            Assert.That(accepted.ReplayEvaluation, Is.Not.Null);
            Assert.That(audit.Causes.Single(cause => cause.Finding.Reason == ComplianceReason.SourceConflict).Source, Is.SameAs(conclusion));
            Assert.That(audit.EffectiveEvaluation.SourceKey, Is.EqualTo("concluded"));
            Assert.That(audit.EffectiveEvaluation.SourceText, Is.EqualTo("Apache-2.0"));
            Assert.That(audit.EffectiveEvaluation.AreActionsSuppressed, Is.True);
            Assert.That(audit.ReplayEvaluation!.GetActionSummary().CurrentActions, Has.Length.EqualTo(1));
            Assert.That(accepted.EffectiveEvaluation.Finding, Is.SameAs(accepted.EffectiveFinding.Finding));
            Assert.That(accepted.EffectiveEvaluation.ActionSourceKey, Is.EqualTo("declared"));
            Assert.That(accepted.EffectiveEvaluation.ActionSourceText, Is.EqualTo("MIT OR Apache-2.0"));
            var group = aggregate.Policies.Single();
            Assert.That(group.Policy, Is.EqualTo(policy.Identity));
            Assert.That(group.EffectiveProfile, Is.EqualTo("default"));
            Assert.That(group.Outcomes.Select(item => item.Reason), Is.EqualTo(new[] { ComplianceReason.ListedAllow,
                ComplianceReason.NoticeUnverified, ComplianceReason.SourceConflict }));
            var action = group.Actions.Single().Current.Single();
            Assert.That(action.Occurrence.Conclusion, Is.SameAs(accepted));
            Assert.That(action.Action.Kind, Is.EqualTo(ComplianceActionKind.VerifyNotice));
            Assert.That((action.Action.Span?.Start, action.Action.Span?.Length), Is.EqualTo((7, 10)));
            Assert.That(accepted.GetActionSummary().CurrentActions.Single().Span, Is.EqualTo(action.Action.Span));
        }
        [Test]
        public void IdenticalDenialsWithDifferentCompletenessHaveSeparateOutcomeBuckets() {
            const string text = "GPL-3.0-only AND OFL-1.1";
            var policy = Fixtures.Policy();
            var declaration = Source("declared", text);
            var exact = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", text), policy);
            var limited = ComplianceEngine.EvaluateConclusion(declaration, Source("concluded", text.PadRight(201)), policy);
            var aggregate = ComplianceAggregator.Aggregate([exact.ToOccurrence("complete"), limited.ToOccurrence("incomplete")]);
            Assert.That(aggregate.TotalOccurrenceCount, Is.EqualTo(2));
            Assert.That(aggregate.IsComplete, Is.False);
            var group = aggregate.Policies.Single();
            Assert.That(group.Outcomes.Select(item => (item.Decision, item.Reason, item.IsComplete, item.Occurrences.Single().Source)),
                Is.EqualTo(new[] { (ComplianceDecision.Deny, ComplianceReason.AndDenied, true, "complete"),
                    (ComplianceDecision.Deny, ComplianceReason.AndDenied, false, "incomplete") }));
            Assert.That(group.Outcomes[1].Occurrences.Single().Conclusion, Is.SameAs(limited));
            var action = group.Actions.Single().Current.Single();
            Assert.That(action.Occurrence.Conclusion, Is.SameAs(exact));
            Assert.That(action.Occurrence.Evaluation.ActionSourceKey, Is.EqualTo("declared"));
            Assert.That((action.Action.Kind, action.Action.Span?.Start, action.Action.Span?.Length),
                Is.EqualTo((ComplianceActionKind.VerifyNotice, 17, 7)));
        }
        [TestCase(1, CycloneDxIssueCode.FindingLimit, "/components/0")]
        [TestCase(2, CycloneDxIssueCode.FindingLimit, "/components/0/components/0")]
        public void ATruncatedReportCannotClaimATotalEvenWhenAllIncludedFindingsAllow(int limit, CycloneDxIssueCode issue, string pointer) {
            var policy = Fixtures.Policy(PolicyJson);
            using(var document = Fixtures.Json(Document)) {
                var report = CycloneDxComplianceAnalyzer.Analyze(document, policy, limits: new() { MaxFindings = limit });
                var aggregate = ComplianceAggregator.AggregateCycloneDx(report, item => item.Role == ComponentRole.Root);
                Assert.That(aggregate.Summary.Included.Single().Evaluation.Finding.Decision, Is.EqualTo(ComplianceDecision.Allow));
                Assert.That(aggregate.Summary.Excluded.Length, Is.EqualTo(limit - 1));
                Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.Null);
                Assert.That(aggregate.Summary.IsComplete, Is.False);
                Assert.That(aggregate.Issues.Single().Code, Is.EqualTo(issue));
                Assert.That(aggregate.Issues.Single().Pointer, Is.EqualTo(pointer));
            }
        }
        [TestCase("{", CycloneDxIssueCode.InvalidJson)]
        [TestCase("""{"bomFormat":"CycloneDX","specVersion":"1.6","components":[false]}""", CycloneDxIssueCode.InvalidStructure)]
        [TestCase("""{"bomFormat":"CycloneDX","specVersion":"1.5"}""", CycloneDxIssueCode.UnsupportedDocument)]
        public void DocumentIssuesSurviveAnEmptySelection(string json, CycloneDxIssueCode issue) {
            var policy = Fixtures.Policy(PolicyJson);
            using(var document = Fixtures.Json(json)) {
                var aggregate = ComplianceAggregator.AggregateCycloneDx(CycloneDxComplianceAnalyzer.Analyze(document, policy), _ => false);
                Assert.That(aggregate.Policy, Is.EqualTo(policy.Identity));
                Assert.That(aggregate.Summary.IsComplete, Is.False);
                Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.Null);
                Assert.That(aggregate.Summary.Included, Is.Empty);
                Assert.That(aggregate.Summary.Policies, Is.Empty);
                Assert.That(aggregate.Issues.Single().Code, Is.EqualTo(issue));
            }
        }
        [Test]
        public void KnownOccurrenceTotalDoesNotHideAnExcludedIncompleteEvaluation() {
            var policy = Fixtures.Policy(PolicyJson);
            using(var document = Fixtures.Json(Document)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, limits: new() { MaxLicenseEvidenceEntries = 1 });
                var aggregate = ComplianceAggregator.AggregateDetailedCycloneDx(report, item => item.Role == ComponentRole.Root);
                Assert.That(aggregate.Summary.TotalOccurrenceCount, Is.EqualTo(6));
                Assert.That(aggregate.Issues, Is.Empty);
                Assert.That(aggregate.Summary.IsComplete, Is.False);
                Assert.That(aggregate.Summary.Included.Single().Evaluation.IsComplete, Is.True);
                Assert.That(aggregate.Summary.Excluded[0].Evidence!.Coverage.FirstSkippedPointer, Is.EqualTo("/components/0/licenses/0"));
                var unfiltered = ComplianceAggregator.AggregateDetailedCycloneDx(report);
                Assert.That(unfiltered.Summary.Policies.Single().Outcomes.Any(outcome =>
                    !outcome.IsComplete && outcome.Reason == ComplianceReason.LimitExceeded), Is.True);
            }
        }
        [Test]
        public void GeneralInputsDistinguishUnknownCoverageFromACompleteEmptySelection() {
            var evaluation = ComplianceEngine.Evaluate("MIT", Fixtures.Policy(PolicyJson));
            var truncated = ComplianceAggregator.Aggregate([new("prefix", evaluation)], sourceIsComplete: false);
            Assert.That(truncated.TotalOccurrenceCount, Is.Null);
            Assert.That(truncated.IsComplete, Is.False);
            var ignored = ComplianceAggregator.Aggregate([new("ignored", evaluation)], include: _ => false);
            Assert.That(ignored.TotalOccurrenceCount, Is.EqualTo(1));
            Assert.That(ignored.IsComplete, Is.True);
            Assert.That(ignored.Included, Is.Empty);
            Assert.Throws<ArgumentException>(() => ComplianceAggregator.Aggregate([new("same", evaluation), new("same", evaluation)]));
            Assert.Throws<OperationCanceledException>(() => ComplianceAggregator.Aggregate([], cancellationToken: new(canceled: true)));
        }
    }
}
