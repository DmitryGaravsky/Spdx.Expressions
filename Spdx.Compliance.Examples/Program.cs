using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Spdx.Compliance;
using Spdx.Expressions;

namespace Spdx.Compliance.Examples {
    static class Program {
        const string NoticeExpression = "OFL-1.1 OR MIT";
        const string NoticeFile = "NOTICE.txt";
        static int Main(string[] args) {
            if(args is ["--json"])
                return EvidenceExample.Run();
            if(args is ["--persistence"])
                return PersistenceExample.Run();
            if(args is ["--evidence"])
                return EvidenceSetExample.Run();
            if(args is ["--review"])
                return ReviewExample.Run();
            if(args is ["--named-licenses"])
                return NamedLicenseExample.Run();
            if(args.Length != 0)
                return 1;
            using(var catalog = new MemoryStream("""
                [{"id":"sample-correction","artifactKind":"nuget","packageId":"Sample.Library","versionRange":"[1.0.0]",
                  "license":{"id":"BSD-3-Clause","url":"https://spdx.org/licenses/BSD-3-Clause.html"}}]
                """u8.ToArray())) {
                string digest = Convert.ToHexStringLower(SHA256.HashData(catalog));
                catalog.Position = 0;
                string noticeDigest = Convert.ToHexStringLower(SHA256.HashData("notice\n"u8));
                string attributionDigest = Convert.ToHexStringLower(SHA256.HashData("attributions\n"u8));
                string settings = $$"""
                    {"schemaVersion":2,"id":"example","allow":["MIT","Apache-2.0"],
                     "preferredLicenses":["MIT","Apache-2.0"],
                     "allowExactPairs":["GPL-2.0-only WITH Classpath-exception-2.0"],
                     "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                     "termCategories":{"MIT":[],"Apache-2.0":["notice"],"GPL-3.0-only":["strong-copyleft"]},
                     "profiles":{"strict":["GPL-3.0-only"],"distribution":{"notices":[
                       {"terms":["MIT","Apache-2.0"],"file":"{{NoticeFile}}","sha256":"{{noticeDigest}}"},
                       {"terms":["Apache-2.0"],"file":"attributions.txt","sha256":"{{attributionDigest}}"}
                     ]} },
                     "notice":{"license":"OFL-1.1","file":"{{NoticeFile}}","sha256":"{{noticeDigest}}"},
                     "correctionProperties":{"id":"example.correction.id","source":"example.correction.source"},
                     "correctionCatalog":{"sha256":"{{digest}}","source":"Example catalog"} }
                    """;
                using(var policyStream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(settings))) {
                    var policy = CompliancePolicy.Load(policyStream, catalog);
                    var undecided = ComplianceEngine.Evaluate("MIT OR Apache-2.0", policy);
                    var selected = ComplianceEngine.Evaluate("MIT OR Apache-2.0", policy, new() { SelectedBranch = "MIT" });
                    const string expression = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR (MIT OR BSD-3-Clause))";
                    var parsed = SpdxExpressionParser.Parse(expression).Expression!;
                    var alternatives = parsed.Root.EnumerateNodes().OfType<SpdxOrExpression>().ToArray();
                    var choices = new OrSelectionSet(expression, [
                        new(alternatives[2].Span, 0), new(alternatives[1].Span, 1), new(alternatives[0].Span, 0)
                    ]);
                    var residual = choices.ApplySelections(parsed)?.FormatResidual();
                    var selectedRoutes = ComplianceEngine.EvaluateParsed(parsed, policy, new() { OrSelections = choices });
                    var pair = ComplianceEngine.Evaluate("GPL-2.0-only WITH Classpath-exception-2.0", policy);
                    var reference = ComplianceEngine.Evaluate("LicenseRef-Custom", policy);
                    using(var document = new MemoryStream("""
                        {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                          {"type":"library","name":"Sample.Library","version":"1.0.0","bom-ref":"example",
                           "purl":"pkg:nuget/Sample.Library@1.0.0",
                           "properties":[{"name":"example.correction.id","value":"sample-correction"},
                                         {"name":"example.correction.source","value":"Example catalog"}],
                           "licenses":[{"license":{"id":"BSD-3-Clause","acknowledgement":"concluded",
                                                   "url":"https://spdx.org/licenses/BSD-3-Clause.html"}}]},
                          {"name":"First sample","licenses":[{"expression":"OFL-1.1 OR MIT"}]},
                          {"name":"Second sample","licenses":[{"expression":"OFL-1.1 OR MIT"}]}]}
                        """u8.ToArray())) {
                        var report = CycloneDxComplianceAnalyzer.Analyze(document, policy, contextForComponent: occurrence =>
                            occurrence.Pointer == "/components/1" ? new() { SelectedBranch = "OFL-1.1" } : null);
                        var corrected = report.Findings[0];
                        Console.WriteLine($"OR without a choice = {undecided.Finding.Decision}");
                        Console.WriteLine($"OR with MIT selected = {selected.Finding.Decision}");
                        Console.WriteLine($"Residual expression = {residual}");
                        Console.WriteLine($"Independent and nested OR choices = {selectedRoutes.Finding.Decision}");
                        Console.WriteLine($"Exact WITH pair = {pair.Finding.Decision}");
                        Console.WriteLine($"Unresolved reference = {reference.Finding.Reason}");
                        Console.WriteLine($"Correction = {corrected.Correction?.Status}, distribution = {corrected.Evaluation.Finding.Decision}");
                        bool conclusionPass = ShowConclusion(policy);
                        bool recordedConclusionPass = ShowRecordedConclusion(policy);
                        bool alternativesPass = ShowAlternatives(policy);
                        bool categoriesPass = ShowTermCategories(policy);
                        bool noticeActionsPass = ShowNoticeActions(policy, noticeDigest);
                        bool deliveryProfilesPass = ShowDeliveryProfiles(policy, noticeDigest, attributionDigest);
                        var first = report.Findings[1].Evaluation.GetActionSummary().CurrentActions[0];
                        var second = report.Findings[2].Evaluation.GetActionSummary().CurrentActions[0];
                        Console.WriteLine($"SBOM actions by pointer = {first.Kind}, {second.Kind}");
                        return report.IsComplete && conclusionPass && recordedConclusionPass && alternativesPass && categoriesPass &&
                            noticeActionsPass && deliveryProfilesPass &&
                            first.Kind == ComplianceActionKind.VerifyNotice &&
                            second.Kind == ComplianceActionKind.RecordChoice && undecided.Finding.Decision == ComplianceDecision.Conditional &&
                            selected.Finding.Decision == ComplianceDecision.Allow && selectedRoutes.Finding.Decision == ComplianceDecision.Allow &&
                            residual == "(MIT) AND ((MIT))" &&
                            pair.Finding.Decision == ComplianceDecision.Allow &&
                            reference.Finding.Reason == ComplianceReason.ReferenceUnresolved &&
                            corrected.Correction?.Status == CorrectionStatus.Verified &&
                            corrected.Evaluation.Finding.Reason == ComplianceReason.NoPolicyRule ? 0 : 1;
                    }
                }
            }
        }
        static bool ShowRecordedConclusion(CompliancePolicy policy) {
            using(var document = new MemoryStream("""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                  {"licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"MIT OR GPL-3.0-only","acknowledgement":"declared"}]}},
                  {"licenses":[{"license":{"id":"MIT","acknowledgement":"concluded"}}],
                   "evidence":{"licenses":[{"expression":"MIT OR MIT","acknowledgement":"declared"}]}}]}
                """u8.ToArray())) {
                var options = new CycloneDxEvidenceOptions {
                    ConclusionMode = CycloneDxConclusionMode.AcceptUniqueSelection,
                    CheckAllEvidencePresence = true
                };
                var accepted = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, options);
                document.Position = 0;
                var strict = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, options, new() { Profile = "strict" });
                var bound = accepted.Evidence[0].Conclusion?.Comparison.InferredSelection;
                document.Position = 0;
                var replay = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy,
                    new() { ConclusionMode = CycloneDxConclusionMode.Audit }, optionsForComponent: occurrence =>
                        occurrence.Pointer == "/components/0" ? new() { Selection = bound } : null);
                var strictFinding = strict.Evidence[0].EffectiveCause;
                Console.WriteLine($"SBOM conclusion = {accepted.Evidence[0].EffectiveCause.Finding.Decision}");
                Console.WriteLine($"SBOM strict presence = {strictFinding.ProhibitedTerm} at {strictFinding.Pointer}");
                Console.WriteLine($"SBOM ambiguous conclusion = {accepted.Evidence[1].Conclusion?.Comparison.Relationship}");
                return accepted.IsComplete && strict.IsComplete && replay.IsComplete &&
                    accepted.Evidence[0].Conclusion?.Agreement == ConclusionAgreement.InferredSelection &&
                    accepted.Evidence[0].EffectiveCause.Finding.Decision == ComplianceDecision.Allow &&
                    strictFinding.Finding.Reason == ComplianceReason.ProhibitedPresence &&
                    strictFinding.Pointer == "/components/0/evidence/licenses/0/expression" &&
                    accepted.Evidence[1].Conclusion?.Comparison.Relationship == ConclusionRelationship.AmbiguousSelection &&
                    replay.Evidence[0].Conclusion?.Agreement == ConclusionAgreement.SuppliedSelection;
            }
        }
        static bool ShowConclusion(CompliancePolicy policy) {
            var declaration = new ComplianceExpressionSource("declared",
                SpdxExpressionParser.Parse("MIT OR GPL-3.0-only").Expression!);
            var conclusion = new ComplianceExpressionSource("concluded", SpdxExpressionParser.Parse("MIT").Expression!);
            var comparison = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            var audit = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy);
            var accepted = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy,
                trustMode: ConclusionTrustMode.AcceptUniqueSelection);
            var strict = ComplianceEngine.EvaluateConclusion(declaration, conclusion, policy, new() { Profile = "strict" },
                ConclusionTrustMode.AcceptUniqueSelection);
            Console.WriteLine($"Conclusion audit = {audit.EffectiveFinding.Finding.Reason}, replay = {audit.ReplayEvaluation?.Finding.Decision}");
            Console.WriteLine($"Conclusion accepted = {accepted.EffectiveFinding.Finding.Decision}, strict = {strict.EffectiveFinding.Finding.Reason}");
            return comparison.Relationship == ConclusionRelationship.UniqueSelection &&
                audit.EffectiveFinding.Finding.Reason == ComplianceReason.SourceConflict &&
                audit.ReplayEvaluation?.Finding.Decision == ComplianceDecision.Allow &&
                accepted.Agreement == ConclusionAgreement.InferredSelection && accepted.GetActionSummary().CurrentActions.IsEmpty &&
                accepted.EffectiveFinding.Finding.Decision == ComplianceDecision.Allow &&
                strict.EffectiveFinding.Finding.Reason == ComplianceReason.ProhibitedPresence;
        }
        static bool ShowAlternatives(CompliancePolicy policy) {
            var analysis = ComplianceEngine.AnalyzeAlternatives("Apache-2.0 OR MIT", policy);
            var witness = analysis.GetAllowedRoute();
            var ranked = analysis.GetRecommendation();
            var preferences = new ComplianceLicensePreferences(["Apache-2.0", "MIT"]);
            var runtime = analysis.GetRecommendation(preferences);
            string? residual = witness?.Residual.FormatResidual();
            Console.WriteLine($"Source-order route = {residual}, replay = {witness?.ReplayEvaluation.Finding.Decision}");
            Console.WriteLine($"Ranked route = {ranked.Recommendation?.LicenseId}, runtime ranking = {runtime.Recommendation?.LicenseId}");
            return analysis.Availability == ComplianceRouteAvailability.Available &&
                analysis.Evaluation.Finding.Decision == ComplianceDecision.Conditional &&
                residual == "Apache-2.0" && witness?.ReplayEvaluation.Finding.Decision == ComplianceDecision.Allow &&
                ranked.Recommendation?.LicenseId == "MIT" && runtime.Recommendation?.LicenseId == "Apache-2.0";
        }
        static bool ShowTermCategories(CompliancePolicy policy) {
            const string historicalId = "GPL-2.0-with-classpath-exception";
            const string effectivePair = "GPL-2.0-only WITH Classpath-exception-2.0";
            var alias = ComplianceEngine.Evaluate(historicalId, policy).Finding;
            var analysis = ComplianceEngine.AnalyzeAlternatives("(MIT OR GPL-3.0-only) AND Apache-2.0", policy);
            var structural = analysis.GetCategoryAnalysis();
            var allowed = analysis.GetCategoryAnalysis(new() { RouteScope = ComplianceCategoryRouteScope.Allowed });
            Console.WriteLine($"Historical term = {alias.TermAlias?.OriginalTerm}, effective = {alias.TermAlias?.EffectiveTerm}");
            Console.WriteLine($"Structural categories = {string.Join(", ", structural.PossibleCategories)}, required = {string.Join(", ", structural.RequiredCategories)}");
            Console.WriteLine($"Allowed-route categories = {string.Join(", ", allowed.PossibleCategories)}");
            return alias.Reason == ComplianceReason.PairAllowed && alias.TermAlias?.EffectiveTerm == effectivePair &&
                structural.PossibleCategories.SetEquals(["notice", "strong-copyleft"]) && structural.RequiredCategories.SetEquals(["notice"]) &&
                allowed.HasConsideredRoutes && allowed.PossibleCategories.SetEquals(["notice"]) && !allowed.Occurrences[1].IsInScope;
        }
        static bool ShowNoticeActions(CompliancePolicy policy, string noticeDigest) {
            var original = ComplianceEngine.Evaluate(NoticeExpression, policy);
            var open = original.GetActionSummary();
            var choice = open.CurrentActions[0];
            var spans = choice.Span!.Value;
            var ofl = new OrSelectionSet(NoticeExpression, [new(spans, 0)]);
            var mit = new OrSelectionSet(NoticeExpression, [new(spans, 1)]);
            var pending = ComplianceEngine.Evaluate(NoticeExpression, policy, new() { OrSelections = ofl }).GetActionSummary();
            var delivered = new NoticeDelivery("release", true, [new(NoticeFile, noticeDigest)]);
            var checkedNotice = ComplianceEngine.Evaluate(NoticeExpression, policy, new() { OrSelections = ofl, Delivery = delivered });
            var other = ComplianceEngine.Evaluate(NoticeExpression, policy, new() { OrSelections = mit });
            Console.WriteLine($"Open NOTICE route = {choice.Kind}, contingent {open.BranchConditions[0].Action.Kind}");
            Console.WriteLine($"OFL selected = {pending.CurrentActions[0].Kind}");
            Console.WriteLine($"NOTICE verified = {checkedNotice.Finding.Decision}, {checkedNotice.GetActionSummary().CurrentActions.Length} current actions");
            Console.WriteLine($"MIT selected = {other.GetActionSummary().CurrentActions.Length} current actions, inactive {other.Finding.Children[0].Reason}");
            return choice.Kind == ComplianceActionKind.RecordChoice && open.BranchConditions[0].Action.Kind == ComplianceActionKind.VerifyNotice &&
                pending.CurrentActions[0].Kind == ComplianceActionKind.VerifyNotice && checkedNotice.Finding.Decision == ComplianceDecision.Allow &&
                checkedNotice.GetActionSummary().CurrentActions.IsEmpty && other.GetActionSummary().CurrentActions.IsEmpty &&
                other.Finding.Children[0].Reason == ComplianceReason.NoticeUnverified;
        }
        static bool ShowDeliveryProfiles(CompliancePolicy policy, string noticeDigest, string attributionDigest) {
            const string expression = "MIT AND Apache-2.0";
            var baseline = ComplianceEngine.Evaluate(expression, policy);
            var pending = ComplianceEngine.Evaluate(expression, policy, new() { Profile = "distribution" });
            var actions = pending.GetActionSummary().CurrentActions;
            var delivery = new NoticeDelivery("distribution-artifact", true,
                [new(NoticeFile, noticeDigest), new("attributions.txt", attributionDigest)]);
            var ready = ComplianceEngine.Evaluate(expression, policy, new() { Profile = "distribution", Delivery = delivery });
            int sharedSources = actions[0].NoticeSources?.Length ?? 0;
            Console.WriteLine($"Delivery profiles = {baseline.EffectiveProfile}/{baseline.Finding.Decision}, " +
                $"{pending.EffectiveProfile}/{pending.Finding.Decision}, {ready.EffectiveProfile}/{ready.Finding.Decision}");
            Console.WriteLine($"Delivery actions = {actions.Length}, shared file sources = {sharedSources}");
            return baseline.Finding.Decision == ComplianceDecision.Allow && pending.EffectiveProfile == "distribution" &&
                pending.Finding.Decision == ComplianceDecision.Conditional && actions.Length == 2 && sharedSources == 2 &&
                ready.Finding.Decision == ComplianceDecision.Allow &&
                ready.Finding.Children[1].NoticeRequirements is { Length: 2 } &&
                ready.GetActionSummary().CurrentActions.IsEmpty;
        }
    }
}
