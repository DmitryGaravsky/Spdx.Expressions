using System;
using System.IO;
using Spdx.Compliance;
using Spdx.Expressions;

namespace Spdx.Compliance.Examples {
    static class EvidenceSetExample {
        internal static int Run() {
            using(var settings = new MemoryStream("""
                {"schemaVersion":2,"id":"evidence-example","allow":["MIT","OFL-1.1"],
                 "deny":["GPL-3.0-only"],"globalProhibitions":["AGPL-3.0-only"]}
                """u8.ToArray())) {
                var policy = CompliancePolicy.Load(settings);
                var package = EvaluatePackage(policy);
                var font = EvaluateFontFace(policy);
                var aggregate = ComplianceAggregator.Aggregate([
                    package.ToOccurrence("Sample.Library@1.0.0"), font.ToOccurrence("sample.ttc#face=0")
                ]);
                Console.WriteLine($"Package: {package.EffectiveEvaluation.Finding.Decision} / {package.Conclusion?.Agreement}");
                Console.WriteLine($"Font face: {font.EffectiveEvaluation.Finding.Decision} / {font.EffectiveCause.Finding.Reason}");
                Console.WriteLine($"Aggregate: {aggregate.Included.Length} occurrences, complete = {aggregate.IsComplete}");
                return package.IsComplete && package.EffectiveEvaluation.Finding.Decision == ComplianceDecision.Allow &&
                    package.Conclusion?.Agreement == ConclusionAgreement.InferredSelection &&
                    package.AdditionalEvidence[0].ConclusionMatch == ConclusionOriginalMatch.Equal &&
                    !font.IsComplete && !font.Coverage.IsSourceComplete && !font.Coverage.IsInputAnalysisComplete &&
                    font.EffectiveEvaluation.Finding is { Decision: ComplianceDecision.Deny, Reason: ComplianceReason.ProhibitedPresence } &&
                    font.EffectiveCause.EvidenceKey == "font:xml:license" && font.EffectiveCause.ProhibitedTerm == "AGPL-3.0-only" &&
                    font.EffectiveEvaluation.AreActionsSuppressed && font.AdditionalEvidence[2].Status == LicenseEvidenceStatus.NotApplicable &&
                    !aggregate.IsComplete && aggregate.Included.Length == 2 && aggregate.Included[1].EvidenceEvaluation == font ? 0 : 1;
            }
        }
        static LicenseEvidenceEvaluation EvaluatePackage(CompliancePolicy policy) {
            var declaration = LicenseEvidence.FromExpression("package:nuspec:license", "MIT OR GPL-3.0-only") with {
                Role = LicenseEvidenceRole.Declared,
                OriginKey = "Sample.Library.nupkg",
                Location = "Sample.Library.nuspec /package/metadata/license"
            };
            var conclusion = LicenseEvidence.FromIdentifier("release:selection", "MIT") with {
                Role = LicenseEvidenceRole.Concluded,
                OriginKey = "distribution-record"
            };
            var observation = LicenseEvidence.FromIdentifier("package:license-file", "MIT") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable,
                OriginKey = declaration.OriginKey,
                Location = "LICENSE"
            };
            var options = new LicenseEvidenceOptions {
                Conclusion = conclusion,
                TrustMode = ConclusionTrustMode.AcceptUniqueSelection
            };
            return ComplianceEngine.EvaluateEvidence(declaration, policy, [observation], options);
        }
        static LicenseEvidenceEvaluation EvaluateFontFace(CompliancePolicy policy) {
            var parsed = SpdxExpressionParser.Parse("OFL-1.1").Expression!;
            var declaration = LicenseEvidence.FromParsed("font:face0:name13", parsed) with {
                Role = LicenseEvidenceRole.Declared,
                OriginKey = "sample.ttc",
                Location = "face 0 / name ID 13",
                ExpressionStart = 0
            };
            var metadata = LicenseEvidence.FromExpression("font:xml:license", "AGPL-3.0-only") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable,
                OriginKey = declaration.OriginKey,
                Location = "companion metadata /license"
            };
            var missingDocument = LicenseEvidence.Unavailable("font:face0:license-file") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable
            };
            var otherFace = LicenseEvidence.FromIdentifier("font:face1:name13", "MIT") with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.NotApplicable,
                OriginKey = declaration.OriginKey,
                Location = "face 1 / name ID 13"
            };
            var options = new LicenseEvidenceOptions { IsInputAnalysisComplete = false };
            return ComplianceEngine.EvaluateEvidence(declaration, policy, [metadata, missingDocument, otherFace], options);
        }
    }
}
