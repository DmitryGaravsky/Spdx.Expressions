using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NUnit.Framework;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class PreferencePolicyTests {
        [TestCase("""{"schemaVersion":1,"id":"x","preferredLicenses":[]}""")]
        [TestCase("""{"schemaVersion":1,"id":"x","preferredLicenses":null}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":null}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":{}}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":[null]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":[1]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":["MIT","mit"]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferredLicenses":[],"preferredLicenses":["MIT"]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","PreferredLicenses":[]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","preferences":[]}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","profiles":{"strict":{"preferredLicenses":["MIT+"]}}}""")]
        [TestCase("""{"schemaVersion":2,"id":"x","profiles":{"strict":["MIT"],"strict":["Apache-2.0"]}}""")]
        public void RejectsInvalidVersionedPreferenceConfiguration(string json) {
            var exception = Assert.Throws<CompliancePolicyException>(() => Fixtures.Policy(json));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
        }
        [TestCase("MIT ")]
        [TestCase("")]
        [TestCase("MIT+")]
        [TestCase("LicenseRef-Example")]
        [TestCase("DocumentRef-A:LicenseRef-X")]
        [TestCase("MIT OR ISC")]
        [TestCase("MIT WITH LLVM-exception")]
        [TestCase("LLVM-exception")]
        [TestCase("GPL-2.0")]
        [TestCase("Unknown-Spelling")]
        public void BothRankingInputsRequireKnownNondeprecatedOrdinaryIds(string invalid) {
            string item = JsonSerializer.Serialize(invalid);
            var exception = Assert.Throws<CompliancePolicyException>(() =>
                Fixtures.Policy($$"""{"schemaVersion":2,"id":"x","preferredLicenses":[{{item}}]}"""));
            Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
            Assert.That(Assert.Throws<ArgumentException>(() => new ComplianceLicensePreferences([invalid]))!.ParamName,
                Is.EqualTo("licenseIds"));
        }
        [Test]
        public void PreservesSchemaOneRulesAndAcceptsRuntimePreferencesIndependently() {
            const string text = "Apache-2.0 OR MIT";
            const string legacy = """{"schemaVersion":1,"id":"same","allow":["MIT","Apache-2.0"],"profiles":{"strict":["MIT"]}}""";
            const string migrated = """
                {"schemaVersion":2,"id":"same","allow":["MIT","Apache-2.0"],"profiles":{"strict":["MIT"]},
                 "preferredLicenses":["MIT"]}
                """;
            var schemaOne = Fixtures.Policy(legacy);
            var schemaTwo = Fixtures.Policy(migrated);
            Assert.That(schemaOne.Identity.SchemaVersion, Is.EqualTo(1));
            Assert.That(schemaTwo.Identity.SchemaVersion, Is.EqualTo(2));
            Assert.That(schemaTwo.Identity.Sha256, Is.EqualTo(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(migrated)))));
            Assert.That(Fixtures.Policy("""{"schemaVersion":2,"id":"empty","preferredLicenses":[]}""").PreferredLicenses.LicenseIds, Is.Empty);
            Assert.That(Fixtures.Policy("""{"schemaVersion":2,"id":"omitted"}""").PreferredLicenses.LicenseIds, Is.Empty);
            var before = ComplianceEngine.AnalyzeAlternatives(text, schemaOne);
            var after = ComplianceEngine.AnalyzeAlternatives(text, schemaTwo);
            Assert.That(JsonSerializer.Serialize(after.Evaluation.Finding), Is.EqualTo(JsonSerializer.Serialize(before.Evaluation.Finding)));
            Assert.That(before.GetRecommendation().Status, Is.EqualTo(ComplianceRecommendationStatus.Disabled));
            var explicitRanking = new ComplianceLicensePreferences(["MIT"]);
            var runtime = before.GetRecommendation(explicitRanking).Recommendation!;
            Assert.That(runtime.Route.Selections.Selections, Is.EqualTo(after.GetRecommendation().Recommendation!.Route.Selections.Selections));
            Assert.That(runtime.Route.Selections.Selections, Is.EqualTo(new OrSelection[] { new(0, 17, 1) }));
            Assert.That(before.GetRecommendation().Status, Is.EqualTo(ComplianceRecommendationStatus.Disabled));
            Assert.Throws<ArgumentException>(() => new ComplianceLicensePreferences(["MIT", "mit"]));
        }
    }
}
