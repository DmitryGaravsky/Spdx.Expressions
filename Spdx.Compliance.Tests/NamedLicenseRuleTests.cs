using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NUnit.Framework;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class NamedLicenseRuleTests {
        [TestCase(1, "")]
        [TestCase(1, ",\"namedLicenses\":[]")]
        [TestCase(1, ",\"namedLicenses\":null")]
        [TestCase(2, "")]
        [TestCase(2, ",\"namedLicenses\":[]")]
        [TestCase(2, ",\"namedLicenses\":null")]
        public void OmittedEmptyAndNullListsReturnTheNonDefaultEmptyArray(int schema, string member) {
            var policy = Fixtures.Policy($$"""{"schemaVersion":{{schema}},"id":"empty"{{member}} }""");
            Assert.That(policy.GetNamedLicenseRules().IsEmpty, Is.True);
        }
        [TestCase(1)]
        [TestCase(2)]
        public void RetainsValidatedGroupsAndExactDecodedNamesAfterLoad(int schema) {
            var policy = Fixtures.Policy($$"""
                {"schemaVersion":{{schema}},"id":"name-groups","namedLicenses":[
                    {"names":["Foo","Z caf\u00e9","Internal\tTab"],"license":"mit"},
                    {"names":["Names Only"]},
                    {"names":["Owned Terms","Owner Alias"],"owner":"Example\u0020Owner"},
                    {"names":["FOO"],"license":"MIT"},
                    {"names":["Deprecated"],"license":"gpl-2.0"},
                    {"names":["Plus"],"license":"gpl-2.0+"}]}
                """);
            var rules = policy.GetNamedLicenseRules();
            Assert.That(rules.Select(rule => rule.Names.ToArray()), Is.EqualTo(new[] {
                new[] { "Foo", "Z café", "Internal\tTab" }, new[] { "Names Only" }, new[] { "Owned Terms", "Owner Alias" },
                new[] { "FOO" }, new[] { "Deprecated" }, new[] { "Plus" }
            }));
            Assert.That(rules.Select(rule => (rule.DeclaredLicense, rule.License, rule.Owner)), Is.EqualTo(new (string?, string?, string?)[] {
                ("mit", "MIT", null), (null, null, null), (null, null, "Example Owner"), ("MIT", "MIT", null),
                ("gpl-2.0", "GPL-2.0", null), ("gpl-2.0+", "GPL-2.0+", null)
            }));
        }
        [Test]
        public void ReturnsTheCanonicalTermBeforePolicyAliasesAndKeepsDefaultPolicyJsonShape() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"alias","preferredLicenses":["mit"],"verifyConclusions":true,
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                 "namedLicenses":[{"names":["Distinct Named Terms"],"license":"gpl-2.0-with-classpath-exception"}]}
                """);
            var rule = policy.GetNamedLicenseRules().Single();
            Assert.That(rule.DeclaredLicense, Is.EqualTo("gpl-2.0-with-classpath-exception"));
            Assert.That(rule.License, Is.EqualTo("GPL-2.0-with-classpath-exception"));
            var json = JsonSerializer.SerializeToElement(policy);
            Assert.That(json.EnumerateObject().Select(property => property.Name),
                Is.EqualTo(new[] { "Identity", "PreferredLicenses", "VerifyConclusions" }));
            Assert.That(json.GetProperty("Identity").GetProperty("Id").GetString(), Is.EqualTo("alias"));
            Assert.That(json.GetProperty("PreferredLicenses").GetProperty("LicenseIds")[0].GetString(), Is.EqualTo("MIT"));
            Assert.That(json.GetProperty("VerifyConclusions").GetBoolean(), Is.True);
        }
        [TestCase("{}")]
        [TestCase("[null]")]
        [TestCase("[{}]")]
        [TestCase("""[{"names":[]}]""")]
        [TestCase("""[{"names":[null]}]""")]
        [TestCase("""[{"names":[" "]}]""")]
        [TestCase("""[{"names":[" Padded"]}]""")]
        [TestCase("""[{"names":["Padded "]}]""")]
        [TestCase("""[{"names":["Duplicate","\u0044uplicate"]}]""")]
        [TestCase("""[{"names":["Duplicate"]},{"names":["Duplicate"],"license":"MIT"}]""")]
        [TestCase("""[{"names":["Terms"],"owner":"Owner","license":"MIT"}]""")]
        [TestCase("""[{"names":["Terms"],"owner":"Owner "}]""")]
        [TestCase("""[{"names":["Terms"],"license":"Unknown-License"}]""")]
        [TestCase("""[{"names":["Terms"],"license":"GPL-2.0-only WITH Classpath-exception-2.0"}]""")]
        public void RejectsInvalidRulesAtomically(string invalidList) {
            using(var stream = Fixtures.Json($$"""{"schemaVersion":2,"id":"invalid","namedLicenses":{{invalidList}} }""")) {
                var exception = Assert.Throws<CompliancePolicyException>(() => CompliancePolicy.Load(stream));
                Assert.That(exception!.Error, Is.EqualTo(CompliancePolicyError.InvalidPolicy));
                Assert.That(stream.CanRead, Is.True);
            }
        }
        [Test]
        public void ReusesOneImmutableSnapshotAcrossConcurrentReads() {
            var policy = Fixtures.Policy("""
                {"schemaVersion":2,"id":"concurrent","namedLicenses":[{"names":["First","Second"],"license":"MIT"}]}
                """);
            var original = policy.GetNamedLicenseRules();
            var reads = new ImmutableArray<ComplianceNamedLicenseRule>[64];
            Parallel.For(0, reads.Length, index => { reads[index] = policy.GetNamedLicenseRules(); });
            foreach(var read in reads)
                Assert.That(read.Equals(original), Is.True);
            IList<ComplianceNamedLicenseRule> rules = original;
            IList<string> names = original[0].Names;
            Assert.Throws<NotSupportedException>(() => rules.Clear());
            Assert.Throws<NotSupportedException>(() => names[0] = "Changed");
            Assert.That(policy.GetNamedLicenseRules()[0].Names, Is.EqualTo(new[] { "First", "Second" }));
        }
        [Test]
        public void LoadRetainsInclusiveByteAndJsonDepthLimits() {
            const string json = """
                {"schemaVersion":2,"id":"limits","namedLicenses":[{"names":["First","Second"]}]}
                """;
            using(var stream = Fixtures.Json(json)) {
                int bytes = checked((int)stream.Length);
                var limits = new ComplianceLimits { MaxInputBytes = bytes, MaxJsonDepth = 4 };
                var policy = CompliancePolicy.Load(stream, limits: limits);
                Assert.That(policy.GetNamedLicenseRules().Single().Names, Is.EqualTo(new[] { "First", "Second" }));
                stream.Position = 0;
                var byteError = Assert.Throws<CompliancePolicyException>(() =>
                    CompliancePolicy.Load(stream, limits: new() { MaxInputBytes = bytes - 1, MaxJsonDepth = 4 }));
                Assert.That(byteError!.Error, Is.EqualTo(CompliancePolicyError.InputLimit));
                Assert.That(stream.Position, Is.EqualTo(bytes));
                stream.Position = 0;
                var depthError = Assert.Throws<CompliancePolicyException>(() =>
                    CompliancePolicy.Load(stream, limits: new() { MaxInputBytes = bytes, MaxJsonDepth = 3 }));
                Assert.That(depthError!.Error, Is.EqualTo(CompliancePolicyError.InputLimit));
                Assert.That(stream.CanRead, Is.True);
            }
        }
        [Test]
        public void CancellationDuringLoadPropagatesWithoutDisposingTheInput() {
            byte[] json = """{"schemaVersion":2,"id":"cancel","namedLicenses":[{"names":["First","Second"]}]}"""u8.ToArray();
            using(var cancellation = new CancellationTokenSource())
            using(var stream = new CancellingStream(json, cancellation)) {
                var exception = Assert.Throws<OperationCanceledException>(() =>
                    CompliancePolicy.Load(stream, cancellationToken: cancellation.Token));
                Assert.That(exception!.CancellationToken, Is.EqualTo(cancellation.Token));
                Assert.That(stream.Position, Is.Positive);
                Assert.That(stream.CanRead, Is.True);
            }
        }
        sealed class CancellingStream(byte[] json, CancellationTokenSource cancellation) : MemoryStream(json) {
            public override int Read(Span<byte> buffer) {
                int count = base.Read(buffer);
                cancellation.Cancel();
                return count;
            }
        }
    }
}
