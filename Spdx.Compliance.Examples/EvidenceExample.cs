using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Spdx.Compliance;
using Spdx.Expressions;

namespace Spdx.Compliance.Examples {
    static class EvidenceExample {
        const string Original = "MIT OR GPL-3.0-only";
        const string OriginalPointer = "/components/0/evidence/licenses/0/expression";
        const string Repeated = "MIT OR MIT";
        const string RepeatedPointer = "/components/1/evidence/licenses/0/expression";
        const string NoticeExpression = "OFL-1.1 OR MIT";
        const string NoticeSource = "original-notice-route";
        const string CorrectionKind = "extension-manifest";
        const string LicenseUrl = "https://spdx.org/licenses/MIT.html";
        internal static int Run() {
            using(var catalog = new MemoryStream("""
                [{"id":"manifest-rule","artifactKind":"extension-manifest","subject":{"publisher":"Sample","id":"Editor"},
                  "versionRange":"[1.0.0,2.0.0)","license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}]
                """u8.ToArray())) {
                string digest = Convert.ToHexStringLower(SHA256.HashData(catalog));
                catalog.Position = 0;
                string settings = $$$"""
                    {"schemaVersion":2,"id":"evidence-sample","allow":["MIT"],"deny":["GPL-3.0-only"],
                     "profiles":{"strict":["GPL-3.0-only"]},"verifyConclusions":true,"preferredLicenses":["MIT"],
                     "notice":{"license":"OFL-1.1","file":"NOTICE","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
                     "correctionCatalog":{"sha256":"{{{digest}}}","source":"Sample catalog"} }
                    """;
                using(var input = new MemoryStream(Encoding.UTF8.GetBytes(settings))) {
                    return Analyze(CompliancePolicy.Load(input, catalog));
                }
            }
        }
        static int Analyze(CompliancePolicy policy) {
            string json = $$$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                  {"purl":"pkg:nuget/Sample@1.0.0","licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"{{{Original}}}","acknowledgement":"declared"}]}},
                  {"purl":"pkg:nuget/Sample@1.0.0","licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"{{{Repeated}}}","acknowledgement":"declared"}]}},
                  {"licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"MIT AND GPL-3.0-only","acknowledgement":"declared"}]}}]}
                """;
            using(var document = new MemoryStream(Encoding.UTF8.GetBytes(json))) {
                var accepted = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy);
                document.Position = 0;
                var strict = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, context: new() { Profile = "strict" });
                document.Position = 0;
                var audit = new CycloneDxEvidenceOptions { ConclusionMode = CycloneDxConclusionMode.Audit };
                var explicitChoice = new ConclusionSelection(RepeatedPointer, new(Repeated, [new(0, 10, 1)]));
                var replay = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, audit, optionsForComponent: occurrence =>
                    occurrence.Pointer == "/components/1" ? new() { Selection = explicitChoice } : null);
                document.Position = 0;
                var truncated = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, limits: new() { MaxFindings = 1 });
                document.Position = 0;
                var exhausted = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, limits: new() { MaxLicenseEvidenceEntries = 1 });
                var all = ComplianceAggregator.AggregateDetailedCycloneDx(accepted);
                var partial = ComplianceAggregator.AggregateDetailedCycloneDx(truncated).Summary;
                var verified = accepted.Evidence[0];
                var prohibited = strict.Evidence[0];
                var ambiguous = accepted.Evidence[1];
                var supplied = replay.Evidence[1];
                var denied = accepted.Evidence[2];
                var skipped = exhausted.Evidence[0];
                var ordinary = ComplianceEngine.Evaluate("mit", policy);
                var ranking = ComplianceEngine.AnalyzeAlternatives(Repeated, policy).GetRecommendation().Recommendation!;
                var noticePair = CompareNoticeRoute(policy);
                var pairAggregate = ComplianceAggregator.Aggregate([
                    noticePair.Audit.ToOccurrence("audit"),
                    noticePair.Accepted.ToOccurrence("adopted")
                ]);
                var action = pairAggregate.Policies.Single().Actions.Single().Current.Single();
                var ambiguousEvaluation = accepted.Report.Findings[1].Evaluation;
                var suppliedEvaluation = replay.Report.Findings[1].Evaluation;
                var (trusted, missing) = VerifyCorrection(policy);
                bool matches = accepted.IsComplete && strict.IsComplete && replay.IsComplete &&
                    verified.Conclusion?.Agreement == ConclusionAgreement.InferredSelection &&
                    verified.EffectiveCause.Finding is { Decision: ComplianceDecision.Allow, Reason: ComplianceReason.ChoiceAllowed } &&
                    prohibited.EffectiveCause is {
                        Pointer: OriginalPointer, ProhibitedTerm: "GPL-3.0-only",
                        Finding: { Decision: ComplianceDecision.Deny, Reason: ComplianceReason.ProhibitedPresence }
                    } &&
                    ambiguous.Conclusion?.Comparison.Relationship == ConclusionRelationship.AmbiguousSelection &&
                    ambiguous.EffectiveCause.Finding is { Decision: ComplianceDecision.Review, Reason: ComplianceReason.SourceConflict } &&
                    supplied.Conclusion?.Agreement == ConclusionAgreement.SuppliedSelection && supplied.EffectiveCause.Finding.SelectedIndex == 1 &&
                    supplied.Conclusion.Comparison.SuppliedSelection?.SourceKey == RepeatedPointer &&
                    suppliedEvaluation.SourceKey == RepeatedPointer && suppliedEvaluation.ActionSourceKey == RepeatedPointer &&
                    denied.EffectiveCause is {
                        Pointer: "/components/2/evidence/licenses/0/expression",
                        Finding: { Decision: ComplianceDecision.Deny, Reason: ComplianceReason.AndDenied }
                    } &&
                    denied.Causes.Count(cause => cause.Finding.Reason == ComplianceReason.SourceConflict) == 1 && denied.ActionSourcePointer is null &&
                    !exhausted.IsComplete && skipped.Conclusion is null && skipped.ActionSourcePointer is null &&
                    skipped.EffectiveCause.Finding is { Decision: ComplianceDecision.Unknown, Reason: ComplianceReason.LimitExceeded } &&
                    all.Summary.IsComplete && all.Summary.TotalOccurrenceCount == 3 && !partial.IsComplete && partial.TotalOccurrenceCount is null &&
                    partial.Included.Length == 1 && partial.Included[0].Evaluation.Finding.Decision == ComplianceDecision.Allow &&
                    ordinary.RegistryIdentity == SpdxLicenseRegistry.Default.Identity &&
                    ranking.LicenseId == "MIT" && ranking.Route.Selections.Selections.Single().OperandIndex == 0 &&
                    ambiguousEvaluation.AreActionsSuppressed && ambiguousEvaluation.GetActionSummary().CurrentActions.IsEmpty &&
                    noticePair.Audit.EffectiveEvaluation is { AreActionsSuppressed: true, Finding.Reason: ComplianceReason.SourceConflict } &&
                    noticePair.Audit.ReplayEvaluation?.GetActionSummary().CurrentActions.Single().Kind == ComplianceActionKind.VerifyNotice &&
                    noticePair.Accepted.EffectiveEvaluation is {
                        ActionSourceKey: NoticeSource, ActionSourceText: NoticeExpression,
                        Finding: { Decision: ComplianceDecision.Conditional, Reason: ComplianceReason.NoticeUnverified }
                    } &&
                    pairAggregate.IsComplete && action.Occurrence.Conclusion == noticePair.Accepted &&
                    action.Action.Kind == ComplianceActionKind.VerifyNotice && action.Action.Span?.Start == 0 && action.Action.Span?.Length == 7 &&
                    trusted.Status == CorrectionStatus.Verified && missing.Status == CorrectionStatus.MissingTrustedIdentity;
                if(!matches) {
                    Console.Error.WriteLine("The evidence example did not produce the expected outcomes.");
                    return 1;
                }
                var output = new {
                    Registry = ordinary.RegistryIdentity,
                    Verified = Project(verified),
                    Strict = Project(prohibited),
                    Ambiguous = Project(ambiguous),
                    Supplied = Project(supplied),
                    MandatoryDenial = Project(denied),
                    Incomplete = Project(skipped),
                    Aggregate = new { partial.IsComplete, partial.TotalOccurrenceCount, Included = partial.Included.Length },
                    StandaloneRecommendation = new {
                        ranking.LicenseId,
                        OperandIndex = ranking.Route.Selections.Selections.Single().OperandIndex,
                        CombinedAdviceSuppressed = ambiguousEvaluation.AreActionsSuppressed
                    },
                    EffectivePair = new {
                        Audit = noticePair.Audit.EffectiveEvaluation.Finding.Reason,
                        Adopted = noticePair.Accepted.EffectiveEvaluation.Finding.Reason,
                        action.Occurrence.Evaluation.ActionSourceKey,
                        Action = action.Action.Kind,
                        action.Action.Span
                    },
                    Correction = new { MarkerFreeCatalog = true, trusted.Status, WithoutIdentity = missing.Status }
                };
                Console.WriteLine(JsonSerializer.Serialize(output, new JsonSerializerOptions {
                    WriteIndented = true,
                    Converters = { new JsonStringEnumConverter() }
                }));
                return 0;
            }
        }
        static (ConclusionEvaluation Audit, ConclusionEvaluation Accepted) CompareNoticeRoute(CompliancePolicy policy) {
            var original = SpdxExpressionParser.Parse(NoticeExpression).Expression!;
            var recorded = SpdxExpressionParser.Parse("OFL-1.1").Expression!;
            var declaration = new ComplianceExpressionSource(NoticeSource, original);
            var conclusion = new ComplianceExpressionSource("concluded-notice-route", recorded);
            return (ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy),
                ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, trustMode: ConclusionTrustMode.AcceptUniqueSelection));
        }
        static object Project(CycloneDxComponentEvidence evidence) {
            var cause = evidence.EffectiveCause;
            return new {
                evidence.Coverage.IsComplete,
                Relationship = evidence.Conclusion?.Comparison.Relationship,
                Agreement = evidence.Conclusion?.Agreement,
                cause.Finding.Decision,
                cause.Finding.Reason,
                cause.Pointer,
                cause.ProhibitedTerm,
                cause.Finding.Span,
                evidence.ActionSourcePointer,
                HasSourceConflict = evidence.Causes.Any(item => item.Finding.Reason == ComplianceReason.SourceConflict)
            };
        }
        static (CorrectionFinding Trusted, CorrectionFinding Missing) VerifyCorrection(CompliancePolicy policy) {
            var assertion = new CorrectionAssertion(CorrectionKind, "manifest-rule", "Sample catalog", new("MIT", null, LicenseUrl));
            var identity = new Dictionary<string, string>(StringComparer.Ordinal) { ["publisher"] = "Sample", ["id"] = "Editor" };
            var subject = new TrustedCorrectionSubject(CorrectionKind, identity, version: "1.1.0");
            return (policy.VerifyCorrection(assertion, subject), policy.VerifyCorrection(assertion));
        }
    }
}
