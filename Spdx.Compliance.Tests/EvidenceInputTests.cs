using System;
using NUnit.Framework;
using Spdx.Expressions;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class EvidenceInputTests {
        [TestCase(null)]
        [TestCase("")]
        [TestCase(" \t\r\n")]
        [TestCase("MIT OR (")]
        [TestCase("  mIt  ")]
        public void ExpressionFieldsPreserveExactTextWithoutParsing(string? text) {
            var evidence = LicenseEvidence.FromExpression("Field", text);
            Assert.That(evidence.Key, Is.EqualTo("Field"));
            Assert.That(evidence.Kind, Is.EqualTo(LicenseEvidenceKind.Expression));
            Assert.That(evidence.Text, Is.EqualTo(text));
            Assert.That(evidence.ParsedExpression, Is.Null);
        }
        [Test]
        public void ParsedEvidenceRetainsTheOriginalParseAndCompleteSourceText() {
            const string text = " \t(mIt OR ISC)\n";
            var parsed = SpdxExpressionParser.Parse(text).Expression!;
            var evidence = LicenseEvidence.FromParsed("parsed", parsed) with { ExpressionStart = 17 };
            Assert.That(evidence.Kind, Is.EqualTo(LicenseEvidenceKind.Expression));
            Assert.That(evidence.Text, Is.EqualTo(text));
            Assert.That(evidence.ParsedExpression, Is.SameAs(parsed));
            Assert.That(evidence.ParsedExpression!.Root.Span.Start, Is.EqualTo(2));
            Assert.That(evidence.ExpressionStart, Is.EqualTo(17));
        }
        [TestCase("")]
        [TestCase("mIt")]
        [TestCase(" invalid SPDX ID ")]
        public void IdentifierFieldsPreserveExactTextWithoutValidation(string identifier) {
            var evidence = LicenseEvidence.FromIdentifier("identifier", identifier);
            Assert.That(evidence.Kind, Is.EqualTo(LicenseEvidenceKind.Identifier));
            Assert.That(evidence.Text, Is.EqualTo(identifier));
            Assert.That(evidence.ParsedExpression, Is.Null);
            Assert.That(evidence.ExpressionStart, Is.Null);
            Assert.That((evidence with { ExpressionStart = 0 }).ExpressionStart, Is.Zero);
        }
        [Test]
        public void SeparatesUnavailableEvidenceFromUninterpretedMaterial() {
            var unavailable = LicenseEvidence.Unavailable("source");
            var uninterpreted = LicenseEvidence.Uninterpreted("source");
            var material = LicenseEvidence.Uninterpreted("source", " \nnotice 📄\t");
            Assert.That(unavailable.Kind, Is.EqualTo(LicenseEvidenceKind.Unavailable));
            Assert.That(unavailable.Text, Is.Null);
            Assert.That(uninterpreted.Kind, Is.EqualTo(LicenseEvidenceKind.Uninterpreted));
            Assert.That(uninterpreted.Text, Is.Null);
            Assert.That(material.Kind, Is.EqualTo(LicenseEvidenceKind.Uninterpreted));
            Assert.That(material.Text, Is.EqualTo(" \nnotice 📄\t"));
            Assert.That(material.ParsedExpression, Is.Null);
        }
        [Test]
        public void AttributionWithCopiesEvidenceAndPreservesCallerValues() {
            const string digest = "ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";
            var original = LicenseEvidence.FromExpression(" Occurrence-A ", " MIT ");
            var attributed = original with {
                Role = LicenseEvidenceRole.Observed,
                Applicability = LicenseEvidenceApplicability.Applicable,
                OriginKey = " Origin-1 ",
                Location = "properties[3]",
                ContentSha256 = digest,
                Document = " Document-A ",
                ExpressionStart = 4
            };
            Assert.That(attributed.Key, Is.EqualTo(" Occurrence-A "));
            Assert.That(attributed.Kind, Is.EqualTo(LicenseEvidenceKind.Expression));
            Assert.That(attributed.Text, Is.EqualTo(" MIT "));
            Assert.That(attributed.Role, Is.EqualTo(LicenseEvidenceRole.Observed));
            Assert.That(attributed.Applicability, Is.EqualTo(LicenseEvidenceApplicability.Applicable));
            Assert.That(attributed.OriginKey, Is.EqualTo(" Origin-1 "));
            Assert.That(attributed.Location, Is.EqualTo("properties[3]"));
            Assert.That(attributed.ContentSha256, Is.EqualTo(digest));
            Assert.That(attributed.Document, Is.EqualTo(" Document-A "));
            Assert.That(attributed.ExpressionStart, Is.EqualTo(4));
            Assert.That(original.Role, Is.EqualTo(LicenseEvidenceRole.Unspecified));
            Assert.That(original.Applicability, Is.EqualTo(LicenseEvidenceApplicability.Unknown));
            Assert.That(original.OriginKey, Is.Null);
            Assert.That(original.Location, Is.Null);
            Assert.That(original.ContentSha256, Is.Null);
            Assert.That(original.Document, Is.Null);
            Assert.That(original.ExpressionStart, Is.Null);
            var cleared = attributed with { OriginKey = null, Location = null, ContentSha256 = null, Document = null, ExpressionStart = null };
            Assert.That(cleared.OriginKey, Is.Null);
            Assert.That(cleared.Location, Is.Null);
            Assert.That(cleared.ContentSha256, Is.Null);
            Assert.That(cleared.Document, Is.Null);
            Assert.That(cleared.ExpressionStart, Is.Null);
        }
        [TestCase("")]
        [TestCase(" \t")]
        public void RejectsBlankKeysAndDocumentIdentities(string value) {
            var parsed = SpdxExpressionParser.Parse("MIT").Expression!;
            var evidence = LicenseEvidence.FromExpression("occurrence", "MIT");
            Assert.Throws<ArgumentException>(() => LicenseEvidence.FromExpression(value, "MIT"));
            Assert.Throws<ArgumentException>(() => LicenseEvidence.FromParsed(value, parsed));
            Assert.Throws<ArgumentException>(() => LicenseEvidence.FromIdentifier(value, "MIT"));
            Assert.Throws<ArgumentException>(() => LicenseEvidence.Uninterpreted(value));
            Assert.Throws<ArgumentException>(() => LicenseEvidence.Unavailable(value));
            Assert.Throws<ArgumentException>(() => _ = evidence with { OriginKey = value });
            Assert.Throws<ArgumentException>(() => _ = evidence with { Document = value });
        }
        [Test]
        public void RejectsNullRequiredFactoryInputs() {
            Assert.Throws<ArgumentNullException>(() => LicenseEvidence.Unavailable(null!));
            Assert.Throws<ArgumentNullException>(() => LicenseEvidence.FromParsed("occurrence", null!));
            Assert.Throws<ArgumentNullException>(() => LicenseEvidence.FromIdentifier("occurrence", null!));
        }
        [Test]
        public void RejectsInvalidAttributionInWithExpressions() {
            var evidence = LicenseEvidence.Unavailable("source");
            Assert.Throws<ArgumentOutOfRangeException>(() => _ = evidence with { Role = (LicenseEvidenceRole)42 });
            Assert.Throws<ArgumentOutOfRangeException>(() => _ = evidence with { Applicability = (LicenseEvidenceApplicability)(-1) });
            Assert.Throws<ArgumentException>(() => _ = evidence with { ContentSha256 = new string('A', 63) });
            Assert.Throws<ArgumentException>(() => _ = evidence with { ContentSha256 = new string('g', 64) });
        }
        [Test]
        public void OffsetRangeCountsUtf16UnitsAndAllowsAnEmptyFragment() {
            var expression = LicenseEvidence.FromExpression("expression", "📄!");
            var empty = LicenseEvidence.FromExpression("empty", "");
            var boundary = expression with { ExpressionStart = int.MaxValue - 3 };
            Assert.That(boundary.ExpressionStart, Is.EqualTo(int.MaxValue - 3));
            Assert.That((empty with { ExpressionStart = int.MaxValue }).ExpressionStart, Is.EqualTo(int.MaxValue));
            Assert.Throws<ArgumentOutOfRangeException>(() => _ = expression with { ExpressionStart = int.MaxValue - 2 });
            Assert.Throws<ArgumentOutOfRangeException>(() => _ = empty with { ExpressionStart = -1 });
        }
        [Test]
        public void RejectsAnOffsetWithoutExactExpressionOrIdentifierText() {
            var absent = LicenseEvidence.FromExpression("absent", null);
            var uninterpreted = LicenseEvidence.Uninterpreted("material", "MIT");
            var unavailable = LicenseEvidence.Unavailable("unavailable");
            Assert.Throws<ArgumentException>(() => _ = absent with { ExpressionStart = 0 });
            Assert.Throws<ArgumentException>(() => _ = uninterpreted with { ExpressionStart = 0 });
            Assert.Throws<ArgumentException>(() => _ = unavailable with { ExpressionStart = 0 });
        }
        [Test]
        public void OptionsPreserveSuppliedInputsAndIndependentCompletenessFlags() {
            var defaults = new LicenseEvidenceOptions();
            Assert.That(defaults.Conclusion, Is.Null);
            Assert.That(defaults.TrustMode, Is.EqualTo(ConclusionTrustMode.Audit));
            Assert.That(defaults.Selection, Is.Null);
            Assert.That(defaults.IsSourceComplete, Is.True);
            Assert.That(defaults.IsInputAnalysisComplete, Is.True);
            var conclusion = LicenseEvidence.FromExpression("conclusion", "MIT") with { Role = LicenseEvidenceRole.Concluded };
            var selection = new ConclusionSelection("declaration", new("MIT OR ISC", []));
            var supplied = new LicenseEvidenceOptions {
                Conclusion = conclusion,
                TrustMode = ConclusionTrustMode.AcceptUniqueSelection,
                Selection = selection,
                IsSourceComplete = false
            };
            Assert.That(supplied.Conclusion, Is.SameAs(conclusion));
            Assert.That(supplied.TrustMode, Is.EqualTo(ConclusionTrustMode.AcceptUniqueSelection));
            Assert.That(supplied.Selection, Is.SameAs(selection));
            Assert.That(supplied.IsSourceComplete, Is.False);
            Assert.That(supplied.IsInputAnalysisComplete, Is.True);
            var incompleteAnalysis = new LicenseEvidenceOptions { IsInputAnalysisComplete = false };
            Assert.That(incompleteAnalysis.IsSourceComplete, Is.True);
            Assert.That(incompleteAnalysis.IsInputAnalysisComplete, Is.False);
        }
        [TestCase(LicenseEvidenceRole.Unspecified, LicenseEvidenceApplicability.Unknown)]
        [TestCase(LicenseEvidenceRole.Unspecified, LicenseEvidenceApplicability.Applicable)]
        [TestCase(LicenseEvidenceRole.Concluded, LicenseEvidenceApplicability.Unknown)]
        [TestCase(LicenseEvidenceRole.Concluded, LicenseEvidenceApplicability.Applicable)]
        public void RetainsDesignatedConclusionEvenWhenItsContentIsUnavailable(LicenseEvidenceRole role,
            LicenseEvidenceApplicability applicability) {
            var evidence = LicenseEvidence.Unavailable("conclusion") with { Role = role, Applicability = applicability };
            var options = new LicenseEvidenceOptions { Conclusion = evidence };
            Assert.That(options.Conclusion, Is.SameAs(evidence));
        }
        [TestCase(LicenseEvidenceRole.Declared, LicenseEvidenceApplicability.Applicable)]
        [TestCase(LicenseEvidenceRole.Observed, LicenseEvidenceApplicability.Unknown)]
        [TestCase(LicenseEvidenceRole.Concluded, LicenseEvidenceApplicability.NotApplicable)]
        [TestCase(LicenseEvidenceRole.Unspecified, LicenseEvidenceApplicability.NotApplicable)]
        public void RejectsInconsistentDesignatedConclusion(LicenseEvidenceRole role, LicenseEvidenceApplicability applicability) {
            var evidence = LicenseEvidence.FromExpression("conclusion", "MIT") with { Role = role, Applicability = applicability };
            Assert.Throws<ArgumentException>(() => _ = new LicenseEvidenceOptions { Conclusion = evidence });
        }
        [Test]
        public void RejectsUndefinedConclusionTrustMode() {
            Assert.Throws<ArgumentOutOfRangeException>(() => _ = new LicenseEvidenceOptions { TrustMode = (ConclusionTrustMode)42 });
        }
    }
}
