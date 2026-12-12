using System.Linq;
using System.Text;
using System.Text.Json;
using NUnit.Framework;
using Spdx.Compliance.Examples;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class PersistenceExampleTests {
        const string Header = """
            {"format":"spdx-compliance-selection","version":1,"sourceKey":"d","sourceText":"MIT OR Apache-2.0",
            """;
        const string Choice = """{"start":0,"length":17,"operandIndex":0}""";
        [TestCase("""{"start":0,"length":17}""")]
        [TestCase("""{"length":17,"operandIndex":0}""")]
        [TestCase("""{"start":0,"operandIndex":0}""")]
        [TestCase("""{"start":0,"length":17,"operandIndex":0,"operandIndex":1}""")]
        [TestCase("""{"start":0,"length":17,"operandIndex":0,"other":0}""")]
        [TestCase("""{"start":0,"length":17,"operandIndex":"0"}""")]
        [TestCase("""{"start":0,"length":17,"operandIndex":-1}""")]
        [TestCase("""{"start":0,"length":0,"operandIndex":0}""")]
        [TestCase("null")]
        public void RejectsInvalidEntryWithoutFallingBackToAnotherChoice(string entry) {
            var json = Encoding.UTF8.GetBytes(Header + "\"selections\":[" + Choice + "," + entry + "]}");
            Assert.Throws<JsonException>(() => PersistenceExample.Read(json));
        }
        [Test]
        public void RejectsInvalidOrOversizedRequestsBeforeReplay() {
            string valid = Header + "\"selections\":[]}";
            string tooMany = string.Join(",", Enumerable.Repeat(Choice, 8_193));
            foreach(string invalid in new[] {
                valid.Replace("\"version\":1", "\"version\":2"),
                valid.Replace("\"sourceKey\":\"d\"", "\"sourceKey\":null"),
                valid.Replace("\"sourceKey\":\"d\"", "\"sourceKey\":\" \""),
                valid.Replace("\"selections\":[]", "\"selections\":null"),
                valid.Replace("\"selections\":[]", "\"selections\":[],\"selections\":[]"),
                valid.Replace(",\"selections\":[]", ""),
                valid.Replace("[]", "[" + tooMany + "]"),
                valid + new string(' ', 1_048_576)
            }) {
                var bytes = Encoding.UTF8.GetBytes(invalid);
                Assert.Throws<JsonException>(() => PersistenceExample.Read(bytes));
            }
        }
        [Test]
        public void PreservesAnExplicitEmptyBatchAndAnExplicitZeroIndex() {
            var empty = PersistenceExample.Read(Encoding.UTF8.GetBytes(Header + "\"selections\":[]}"));
            Assert.That(empty.Selections.Selections, Is.Empty);
            var original = new ConclusionSelection("d", new OrSelectionSet("MIT OR Apache-2.0", [new(0, 17, 0)]));
            var json = PersistenceExample.Save(original);
            var restored = PersistenceExample.Read(json);
            Assert.That(restored.SourceKey, Is.EqualTo("d"));
            Assert.That(restored.Selections.SourceText, Is.EqualTo("MIT OR Apache-2.0"));
            Assert.That(restored.Selections.Selections.Single(), Is.EqualTo(new OrSelection(0, 17, 0)));
        }
    }
}
