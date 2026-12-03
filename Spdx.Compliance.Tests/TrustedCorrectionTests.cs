using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using NUnit.Framework;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class TrustedCorrectionTests {
        const string Manifest = "extension-manifest";
        const string Host = "host-assembly";
        const string Source = "review-2026";
        const string Url = "https://spdx.org/licenses/MIT.html";
        const string Exact = """
            {"id":"exact","artifactKind":"extension-manifest","subject":{"publisher":"Acme","id":"Editor"},
             "license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}
            """;
        const string Range = """
            {"id":"range","artifactKind":"host-assembly","subject":{"publisher":"Acme","provider":"Acme.Tools","evidence":"Editor.Core"},
             "versionRange":"[1.2.0-beta.2,2.0.0)","license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}
            """;
        const string Legacy = """
            {"id":"old","artifactKind":"nuget","packageId":"Sample","versionRange":"[1.0.0]",
             "license":{"id":"MIT","url":"https://spdx.org/licenses/MIT.html"}}
            """;
        [Test]
        public void ExactTupleIsVerifiedIndependentlyOfPolicy() {
            var policy = Pinned($"[{Exact}]");
            var subject = new TrustedCorrectionSubject(Manifest, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
                ["id"] = "Editor",
                ["publisher"] = "Acme"
            });
            var finding = policy.VerifyCorrection(Claim(), subject);
            Assert.That(finding.Status, Is.EqualTo(CorrectionStatus.Verified));
            Assert.That(finding.CatalogSha256, Is.EqualTo(Hash($"[{Exact}]")));
            Assert.That(finding.SourceMatchesCatalog, Is.True);
            Assert.That(finding.ArtifactKind, Is.EqualTo(Manifest));
            Assert.That(finding.Applicability, Is.EqualTo(CorrectionApplicability.Matched));
            Assert.That(finding.ApplicableRuleId, Is.EqualTo("exact"));
            Assert.That(ComplianceEngine.Evaluate("MIT", policy).Finding.Decision, Is.EqualTo(ComplianceDecision.Deny));
        }
        [Test]
        public void MarkerFreeCatalogVerifiesDirectClaimsAndReportsUnsupportedExplicitAdapterChecks() {
            var policy = Pinned($"[{Exact}]", allow: true, markers: false);
            Assert.That(policy.VerifyCorrection(Claim(), Extension()).Status, Is.EqualTo(CorrectionStatus.Verified));
            const string text = "MIT OR Apache-2.0";
            string json = $$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{{Component("manifest", "exact", Source)}},
                 {"licenses":[{"expression":"{{text}}"}]}]}
                """;
            using(var document = Fixtures.Json(json)) {
                var report = CycloneDxComplianceAnalyzer.Analyze(document, policy);
                Assert.That(report.Findings[0].Correction, Is.Null);
                Assert.That(report.Findings[0].Evaluation.Finding.Decision, Is.EqualTo(ComplianceDecision.Allow));
            }
            using(var document = Fixtures.Json(json)) {
                var result = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, optionsForComponent: _ =>
                    new() { CorrectionArtifactKind = Manifest, CorrectionSubject = Extension() });
                foreach(var component in result.Report.Findings) {
                    var correction = component.Correction!;
                    Assert.That(correction.Status, Is.EqualTo(CorrectionStatus.UnsupportedArtifactKind));
                    Assert.That(correction.Applicability, Is.EqualTo(CorrectionApplicability.UnsupportedArtifactKind));
                    Assert.That(correction.ArtifactKind, Is.EqualTo(Manifest));
                    Assert.That(correction.CatalogSha256, Is.EqualTo(policy.Identity.CatalogSha256));
                    Assert.That(component.Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.CorrectionMismatch));
                    Assert.That(component.Evaluation.AreActionsSuppressed, Is.True);
                }
                Assert.That(ComplianceAggregator.AggregateDetailedCycloneDx(result).Summary.Policies.Single().Actions, Is.Empty);
            }
        }
        [Test]
        public void MarkerFreeCatalogDoesNotOptLegacySelectorsIntoDirectVerification() {
            var missingMarkers = Assert.Throws<CompliancePolicyException>(() => Pinned($"[{Legacy}]", markers: false));
            Assert.That(missingMarkers!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
            var oldSchema = Assert.Throws<CompliancePolicyException>(() => Pinned($"[{Exact}]", markers: false, schema: 1));
            Assert.That(oldSchema!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [TestCase("publisher", "acme")]
        [TestCase("Publisher", "Acme")]
        [TestCase("publisher", "Acme ")]
        [TestCase("other", "Acme")]
        public void ExactKeysAndValuesAreOrdinal(string key, string value) {
            var policy = Pinned($"[{Exact}]");
            var subject = new TrustedCorrectionSubject(Manifest, new Dictionary<string, string> { ["id"] = "Editor", [key] = value });
            var finding = policy.VerifyCorrection(Claim(), subject);
            Assert.That(finding.Applicability, Is.EqualTo(CorrectionApplicability.NoMatchingRule));
            Assert.That(finding.Status, Is.EqualTo(CorrectionStatus.SelectorMismatch));
        }
        [TestCase("1.2.0-beta.1", CorrectionStatus.SelectorMismatch)]
        [TestCase("1.2.0-beta.2", CorrectionStatus.Verified)]
        [TestCase("1.4.0", CorrectionStatus.Verified)]
        [TestCase("2.0.0", CorrectionStatus.SelectorMismatch)]
        [TestCase("broken", CorrectionStatus.InvalidTrustedVersion)]
        [TestCase(" 1.4.0", CorrectionStatus.InvalidTrustedVersion)]
        [TestCase(null, CorrectionStatus.MissingTrustedIdentity)]
        public void VersionRangeUsesExplicitNuGetVersionSemantics(string? version, CorrectionStatus expected) {
            var policy = Pinned($"[{Range}]");
            Assert.That(policy.VerifyCorrection(Claim(Host, "range"), Assembly(version)).Status, Is.EqualTo(expected));
        }
        [TestCase("Other.Provider", "Editor.Core")]
        [TestCase("Acme.Tools", "Other.Core")]
        public void RangeCannotReplaceAnExactProviderOrEvidenceMatch(string provider, string evidence) {
            var policy = Pinned($"[{Range}]");
            var subject = Assembly("1.5.0", provider, evidence);
            Assert.That(policy.VerifyCorrection(Claim(Host, "range"), subject).Status, Is.EqualTo(CorrectionStatus.SelectorMismatch));
        }
        [Test]
        public void SealAndLicenseChecksRemainIndependentOfApplicability() {
            var policy = Pinned($"[{Exact},{Range},{Legacy}]");
            var assertion = Claim();
            var subject = Extension();
            var provenance = policy.VerifyCorrection(assertion with { Source = "unreviewed" }, subject);
            Assert.That(provenance.Status, Is.EqualTo(CorrectionStatus.InvalidProvenance));
            Assert.That(provenance.SourceMatchesCatalog, Is.False);
            Assert.That(provenance.ApplicableRuleId, Is.EqualTo("exact"));
            Assert.That(policy.VerifyCorrection(assertion with { Id = "range" }, subject).Status, Is.EqualTo(CorrectionStatus.WrongArtifactKind));
            Assert.That(policy.VerifyCorrection(assertion with { Id = "missing" }, subject).Status, Is.EqualTo(CorrectionStatus.SelectorMismatch));
            Assert.That(policy.VerifyCorrection(assertion, Assembly("1.5.0")).Applicability, Is.EqualTo(CorrectionApplicability.WrongArtifactKind));
            var wrongLicense = policy.VerifyCorrection(assertion with { License = new("MIT", null, Url + "/") }, subject);
            Assert.That(wrongLicense.Status, Is.EqualTo(CorrectionStatus.LicenseMismatch));
            Assert.That(wrongLicense.Applicability, Is.EqualTo(CorrectionApplicability.Matched));
            Assert.That(policy.VerifyCorrection(assertion with { License = new("MIT", "MIT License", Url) }, subject).Status,
                Is.EqualTo(CorrectionStatus.LicenseMismatch));
            Assert.That(policy.VerifyCorrection(assertion).Status, Is.EqualTo(CorrectionStatus.MissingTrustedIdentity));
            Assert.That(policy.VerifyCorrection(Claim("nuget", "old"), Extension("nuget")).Status,
                Is.EqualTo(CorrectionStatus.UnsupportedArtifactKind));
        }
        [Test]
        public void ExactRuleCannotWinAgainstAnOverlappingOrUnresolvedRule() {
            const string overlapping = """
                {"id":"range-alternative","artifactKind":"extension-manifest","subject":{"publisher":"Acme","id":"Editor"},
                 "versionRange":"[1.0,2.0)","license":{"name":"Alternative","url":"https://example.test/license"}}
                """;
            var policy = Pinned($"[{Exact},{overlapping}]");
            var ambiguous = policy.VerifyCorrection(Claim(), Extension(version: "1.5.0"));
            Assert.That(ambiguous.Status, Is.EqualTo(CorrectionStatus.AmbiguousSelector));
            Assert.That(ambiguous.Applicability, Is.EqualTo(CorrectionApplicability.Ambiguous));
            Assert.That(ambiguous.ApplicableRuleId, Is.Null);
            Assert.That(policy.VerifyCorrection(Claim(), Extension()).Status, Is.EqualTo(CorrectionStatus.MissingTrustedIdentity));
            Assert.That(policy.VerifyCorrection(Claim(), Extension(version: "2.0.0")).Status, Is.EqualTo(CorrectionStatus.Verified));
            var named = policy.VerifyCorrection(Claim(id: "range-alternative") with {
                License = new(null, "Alternative", "https://example.test/license")
            }, Extension(version: "1.5.0"));
            Assert.That(named.Status, Is.EqualTo(CorrectionStatus.AmbiguousSelector));
            Assert.That(Pinned($"[{overlapping}]").VerifyCorrection(new(Manifest, "range-alternative", Source,
                new(null, "Alternative", "https://example.test/license")), Extension(version: "1.5.0")).Status,
                Is.EqualTo(CorrectionStatus.Verified));
        }
        [Test]
        public void UnsupportedKindsAndMissingPinRemainExplicit() {
            const string catalog = """[{"id":"opaque","artifactKind":"vendor","publisher":"Acme","manifestIds":["Editor"]}]""";
            var finding = Pinned(catalog).VerifyCorrection(Claim("vendor", "opaque"), Extension("vendor"));
            Assert.That(finding.Status, Is.EqualTo(CorrectionStatus.UnsupportedArtifactKind));
            Assert.That(finding.SourceMatchesCatalog, Is.True);
            Assert.That(finding.Applicability, Is.EqualTo(CorrectionApplicability.UnsupportedArtifactKind));
            var unpinned = Fixtures.Policy("""{"schemaVersion":2,"id":"unpinned"}""").VerifyCorrection(Claim(), Extension());
            Assert.That(unpinned.Status, Is.EqualTo(CorrectionStatus.Unverified));
            Assert.That(unpinned.CatalogSha256, Is.Null);
            Assert.That(unpinned.SourceMatchesCatalog, Is.Null);
            Assert.That(unpinned.Applicability, Is.EqualTo(CorrectionApplicability.NotChecked));
        }
        [TestCase("{}", "")]
        [TestCase("""{"publisher":true}""", "")]
        [TestCase("""{"publisher":"Acme"}""", ""","versionRange":"1.*" """)]
        [TestCase("""{"publisher":"Acme"}""", ""","versionRange":"(1.0,1.0]" """)]
        [TestCase("""{"publisher":"Acme"}""", ""","packageId":"Acme" """)]
        public void RejectsMalformedOptedInSelectors(string subject, string extra) {
            var json = $$"""
                [{"id":"broken","artifactKind":"native","subject":{{subject}},"license":{"id":"MIT","url":"{{Url}}"}{{extra}}}]
                """;
            var error = Assert.Throws<CompliancePolicyException>(() => Pinned(json));
            Assert.That(error!.Error, Is.EqualTo(CompliancePolicyError.InvalidCatalog));
        }
        [Test]
        public void BadDigestFailsBeforeCatalogParsing() {
            var error = Assert.Throws<CompliancePolicyException>(() => Pinned("bad JSON", pin: new string('0', 64)));
            Assert.That(error!.Error, Is.EqualTo(CompliancePolicyError.CatalogPinMismatch));
        }
        [Test]
        public void CycloneDxUsesKindSpecificMarkersAndKeepsDistributionIndependent() {
            var policy = Pinned($"[{Exact},{Range},{Legacy}]");
            using(var document = Fixtures.Json($$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[
                 {{Component("manifest", "exact", Source)}},
                 {{Component("host", "range", Source)}},
                 {{Component("manifest", "exact", Source)}},
                 {{Component("manifest", "range", Source)}},
                 {{Component("manifest", "exact", Source, acknowledgement: "declared")}},
                 {{Component("manifest", "exact", Source, extra: """,{"name":"manifest.id","value":"exact"}""")}},
                 {"name":"Sample","version":"1.0.0","purl":"pkg:nuget/Sample@1.0.0",
                  "properties":[{"name":"legacy.id","value":"old"},{"name":"legacy.source","value":"{{Source}}"}],
                  "licenses":[{"license":{"id":"MIT","url":"{{Url}}","acknowledgement":"concluded"} }]}]}
                """)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, optionsForComponent: occurrence => occurrence.Pointer switch {
                    "/components/1" => new() { CorrectionArtifactKind = Host, CorrectionSubject = Assembly("1.5.0") },
                    "/components/2" => new() { CorrectionArtifactKind = Manifest },
                    "/components/6" => null,
                    _ => new() { CorrectionArtifactKind = Manifest, CorrectionSubject = Extension() }
                });
                var statuses = new[] { CorrectionStatus.Verified, CorrectionStatus.Verified, CorrectionStatus.MissingTrustedIdentity,
                    CorrectionStatus.WrongArtifactKind, CorrectionStatus.LicenseMismatch, CorrectionStatus.InvalidProvenance, CorrectionStatus.Verified };
                Assert.That(report.Report.Findings.Length, Is.EqualTo(statuses.Length));
                for(int i = 0; i < statuses.Length; i++) {
                    Assert.That(report.Report.Findings[i].Correction?.Status, Is.EqualTo(statuses[i]), $"index {i}");
                    Assert.That(report.Report.Findings[i].Evaluation.Finding.Decision, Is.EqualTo(ComplianceDecision.Deny), $"index {i}");
                }
                Assert.That(report.Report.Findings[6].Correction!.Applicability, Is.Null);
            }
        }
        [Test]
        public void IncompleteCorrectionKeepsAnOtherwiseAllowedOccurrenceInReview() {
            var policy = Pinned($"[{Exact}]", allow: true);
            using(var document = Fixtures.Json($$"""
                {"bomFormat":"CycloneDX","specVersion":"1.6","components":[{{Component("manifest", "exact", Source)}}]}
                """)) {
                var report = CycloneDxComplianceAnalyzer.AnalyzeDetailed(document, policy, optionsForComponent: _ =>
                    new() { CorrectionArtifactKind = Manifest });
                Assert.That(report.Report.Findings[0].Correction?.Status, Is.EqualTo(CorrectionStatus.MissingTrustedIdentity));
                Assert.That(report.Report.Findings[0].Evaluation.Finding.Reason, Is.EqualTo(ComplianceReason.CorrectionMismatch));
                Assert.That(report.Evidence[0].EffectiveCause.Pointer, Is.EqualTo("/components/0"));
            }
        }
        [Test]
        public void TrustedIdentityIsSnapshottedAndCancellationPropagates() {
            var items = new Dictionary<string, string> { ["publisher"] = "Acme", ["id"] = "Editor" };
            var subject = new TrustedCorrectionSubject(Manifest, items);
            items["publisher"] = "Other";
            var policy = Pinned($"[{Exact}]");
            Assert.That(policy.VerifyCorrection(Claim(), subject).Status, Is.EqualTo(CorrectionStatus.Verified));
            var cancelled = new CancellationToken(canceled: true);
            Assert.Throws<OperationCanceledException>(() => policy.VerifyCorrection(Claim(), subject, cancelled));
            Assert.Throws<OperationCanceledException>(() => new TrustedCorrectionSubject(Manifest, items, cancellationToken: cancelled));
        }
        static CorrectionAssertion Claim(string kind = Manifest, string id = "exact") {
            return new(kind, id, Source, new("MIT", null, Url));
        }
        static TrustedCorrectionSubject Extension(string kind = Manifest, string? version = null) {
            return new(kind, new Dictionary<string, string> { ["publisher"] = "Acme", ["id"] = "Editor" }, version);
        }
        static TrustedCorrectionSubject Assembly(string? version, string provider = "Acme.Tools", string evidence = "Editor.Core") {
            return new(Host, new Dictionary<string, string> { ["publisher"] = "Acme", ["provider"] = provider, ["evidence"] = evidence }, version);
        }
        static string Hash(string text) {
            return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
        }
        static CompliancePolicy Pinned(string catalog, string? pin = null, bool allow = false, bool markers = true, int schema = 2) {
            const string properties = """
                "correctionProperties":{"id":"legacy.id","source":"legacy.source"},
                "correctionPropertiesByKind":{"extension-manifest":{"id":"manifest.id","source":"manifest.source"},
                   "host-assembly":{"id":"host.id","source":"host.source"} },
                """;
            using(var policy = Fixtures.Json($$"""
                {"id":"corrections","schemaVersion":{{schema}},"{{(allow ? "allow" : "deny")}}":["MIT"],
                 {{(markers ? properties : "")}}
                 "correctionCatalog":{"source":"{{Source}}","sha256":"{{pin ?? Hash(catalog)}}"} }
                """))
            using(var bytes = Fixtures.Json(catalog)) {
                return CompliancePolicy.Load(policy, bytes);
            }
        }
        static string Component(string prefix, string id, string source, string acknowledgement = "concluded", string extra = "") {
            return $$"""
                {"type":"file","name":"specimen","properties":[{"name":"{{prefix}}.id","value":"{{id}}"},
                 {"name":"{{prefix}}.source","value":"{{source}}"}{{extra}}],
                 "licenses":[{"license":{"id":"MIT","url":"{{Url}}","acknowledgement":"{{acknowledgement}}"} }]}
                """;
        }
    }
}
