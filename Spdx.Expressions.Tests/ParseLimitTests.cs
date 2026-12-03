using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;

namespace Spdx.Expressions.Tests {
    [TestFixture]
    public sealed class ParseLimitTests {
        const string Mixed = " \t((M+ WITH Exc) OR DocumentRef-DD:LicenseRef-ZZZ OR LicenseRef-Q) AND N\r\n";
        [TestCase(" \r\nM+", SpdxParseLimitKind.InputLength, 4, 5, SpdxParseLimitMeasurement.Exact, 0, 5)]
        [TestCase("  Abcd", SpdxParseLimitKind.IdentifierLength, 2, 4, SpdxParseLimitMeasurement.Exact, 2, 4)]
        [TestCase("ABCDEFGHIJKLMNO", SpdxParseLimitKind.IdentifierLength, 2, 12, SpdxParseLimitMeasurement.LowerBound, 0, 12)]
        [TestCase("M WITH Longer", SpdxParseLimitKind.IdentifierLength, 3, 6, SpdxParseLimitMeasurement.Exact, 7, 6)]
        [TestCase("LicenseRef-XYZ", SpdxParseLimitKind.IdentifierLength, 1, 2, SpdxParseLimitMeasurement.LowerBound, 11, 2)]
        [TestCase("DocumentRef-DD:LicenseRef-L", SpdxParseLimitKind.IdentifierLength, 1, 2, SpdxParseLimitMeasurement.LowerBound, 12, 2)]
        [TestCase("DocumentRef-D:LicenseRef-XYZ", SpdxParseLimitKind.IdentifierLength, 1, 2, SpdxParseLimitMeasurement.LowerBound, 25, 2)]
        [TestCase("M OR N", SpdxParseLimitKind.Tokens, 2, 3, SpdxParseLimitMeasurement.LowerBound, 5, 1)]
        [TestCase("M OR N", SpdxParseLimitKind.Nodes, 2, 3, SpdxParseLimitMeasurement.LowerBound, 5, 1)]
        [TestCase("  ((M))", SpdxParseLimitKind.ParenthesisDepth, 1, 2, SpdxParseLimitMeasurement.LowerBound, 3, 1)]
        public void NativeFailuresKeepTheirCodeAndSpanAndIdentifyTheBudget(string source, SpdxParseLimitKind kind,
            int limit, int observed, SpdxParseLimitMeasurement measurement, int start, int length) {
            var result = SpdxExpressionParser.Parse(source, CreateOptions(kind, limit));
            Assert.That(result.Status, Is.EqualTo(SpdxParseStatus.LimitExceeded));
            Assert.That(result.Expression, Is.Null);
            AssertLimit(result.Diagnostics.Single(), kind, limit, observed, measurement, start, length);
        }
        [TestCase(SpdxParseLimitKind.InputLength, 74, 0, 74)]
        [TestCase(SpdxParseLimitKind.IdentifierLength, 3, 12, 3)]
        [TestCase(SpdxParseLimitKind.Tokens, 14, 2, 70)]
        [TestCase(SpdxParseLimitKind.Nodes, 9, 2, 70)]
        [TestCase(SpdxParseLimitKind.ParenthesisDepth, 2, 3, 1)]
        public void RecheckHasTheSameInclusiveBoundaryAndReportsExactMeasurements(SpdxParseLimitKind kind,
            int observed, int start, int length) {
            var parse = SpdxLicenseFieldReader.Read(Mixed, new() {
                MaxInputLength = 100,
                MaxIdentifierLength = 50,
                MaxTokens = 50,
                MaxNodes = 50,
                MaxParenthesisDepth = 50
            });
            Assert.That(parse.Kind, Is.EqualTo(SpdxLicenseFieldKind.Expression));
            var expression = parse.Expression!;
            var exact = CreateOptions(kind, observed);
            var tighter = CreateOptions(kind, observed - 1);
            Assert.That(SpdxExpressionParser.CheckLimits(expression, exact), Is.Null);
            Assert.That(SpdxExpressionParser.Parse(Mixed, exact).Status, Is.EqualTo(SpdxParseStatus.Success));
            Assert.That(SpdxExpressionParser.Parse(Mixed, tighter).Status, Is.EqualTo(SpdxParseStatus.LimitExceeded));
            AssertLimit(SpdxExpressionParser.CheckLimits(expression, tighter)!, kind, observed - 1, observed,
                SpdxParseLimitMeasurement.Exact, start, length);
            Assert.That(SpdxExpressionParser.CheckLimits(expression, exact), Is.Null);
            Assert.That(expression.SourceText, Is.SameAs(Mixed));
        }
        [TestCase("(M+ WITH E) AND N OR LicenseRef-L", 1, -1, 0)]
        [TestCase("M WITH EEEE", 4, 7, 4)]
        [TestCase("DocumentRef-DDDD:LicenseRef-L", 4, 12, 4)]
        [TestCase("DocumentRef-D:LicenseRef-LLLL", 4, 25, 4)]
        [TestCase("LicenseRef-OR", 2, 11, 2)]
        [TestCase("noassertion", 11, 0, 11)]
        public void IdentifierChecksUseCompleteIdentifiersAndReferenceComponents(string source, int maximum,
            int start, int length) {
            var expression = SpdxExpressionParser.Parse(source).Expression!;
            var inclusive = new SpdxParseOptions { MaxIdentifierLength = maximum };
            Assert.That(SpdxExpressionParser.CheckLimits(expression, inclusive), Is.Null);
            Assert.That(SpdxExpressionParser.Parse(source, inclusive).Status, Is.EqualTo(SpdxParseStatus.Success));
            if(maximum == 1)
                return;
            var tighter = new SpdxParseOptions { MaxIdentifierLength = maximum - 1 };
            AssertLimit(SpdxExpressionParser.CheckLimits(expression, tighter)!, SpdxParseLimitKind.IdentifierLength,
                maximum - 1, maximum, SpdxParseLimitMeasurement.Exact, start, length);
        }
        [Test]
        public void FreshParseAndRecheckMayChooseDifferentCompetingLimits() {
            const string Source = "M OR N";
            var expression = SpdxExpressionParser.Parse(Source).Expression!;
            var options = new SpdxParseOptions { MaxNodes = 1, MaxTokens = 2 };
            var fresh = SpdxExpressionParser.Parse(Source, options);
            AssertLimit(fresh.Diagnostics.Single(), SpdxParseLimitKind.Nodes, 1, 2, SpdxParseLimitMeasurement.LowerBound, 2, 2);
            AssertLimit(SpdxExpressionParser.CheckLimits(expression, options)!, SpdxParseLimitKind.Tokens,
                2, 3, SpdxParseLimitMeasurement.Exact, 0, 6);
        }
        [Test]
        public void RecheckAppliesDefaultDepthRegardlessOfTheOriginalBudget() {
            var loose = new SpdxParseOptions { MaxParenthesisDepth = 256 };
            var atLimit = new string('(', 64) + "M" + new string(')', 64);
            var overLimit = "(" + atLimit + ")";
            Assert.That(SpdxExpressionParser.CheckLimits(SpdxExpressionParser.Parse(atLimit, loose).Expression!), Is.Null);
            var expression = SpdxExpressionParser.Parse(overLimit, loose).Expression!;
            AssertLimit(SpdxExpressionParser.CheckLimits(expression)!, SpdxParseLimitKind.ParenthesisDepth,
                64, 65, SpdxParseLimitMeasurement.Exact, 64, 1);
            Assert.That(SpdxExpressionParser.CheckLimits(expression, loose), Is.Null);
        }
        [Test]
        public void LongFlatChainCountsOneOperatorNodeAndEveryOperatorToken() {
            string source = string.Join(" OR ", Enumerable.Repeat("M", 12_000));
            var exact = new SpdxParseOptions {
                MaxInputLength = 59_996,
                MaxIdentifierLength = 1,
                MaxTokens = 23_999,
                MaxNodes = 12_001,
                MaxParenthesisDepth = 1
            };
            var parsed = SpdxExpressionParser.Parse(source, exact);
            Assert.That(parsed.Status, Is.EqualTo(SpdxParseStatus.Success));
            var expression = parsed.Expression!;
            Assert.That(SpdxExpressionParser.CheckLimits(expression, exact), Is.Null);
            AssertLimit(SpdxExpressionParser.CheckLimits(expression, new() { MaxNodes = 12_000, MaxTokens = int.MaxValue })!,
                SpdxParseLimitKind.Nodes, 12_000, 12_001, SpdxParseLimitMeasurement.Exact, 0, 59_996);
            AssertLimit(SpdxExpressionParser.CheckLimits(expression)!, SpdxParseLimitKind.Tokens,
                16_384, 23_999, SpdxParseLimitMeasurement.Exact, 0, 59_996);
        }
        [Test]
        public void PaddedFieldFailureKeepsTheOriginalCoordinates() {
            var field = SpdxLicenseFieldReader.Read(" \tM OR N\r\n", new() { MaxTokens = 2 });
            Assert.That(field.Kind, Is.EqualTo(SpdxLicenseFieldKind.LimitExceeded));
            Assert.That(field.Expression, Is.Null);
            AssertLimit(field.Diagnostics.Single(), SpdxParseLimitKind.Tokens, 2, 3, SpdxParseLimitMeasurement.LowerBound, 7, 1);
        }
        [Test]
        public void RecheckValidatesArgumentsAndObservesCancellationBeforeReturningAnyOutcome() {
            var expression = SpdxExpressionParser.Parse("MIT").Expression!;
            var token = new CancellationToken(true);
            Assert.Throws<ArgumentNullException>(() => SpdxExpressionParser.CheckLimits(null!, cancellationToken: token));
            Assert.Throws<ArgumentOutOfRangeException>(() => SpdxExpressionParser.CheckLimits(expression, new() { MaxNodes = 0 }, token));
            var passing = Assert.Throws<OperationCanceledException>(() => SpdxExpressionParser.CheckLimits(expression, cancellationToken: token));
            var failing = Assert.Throws<OperationCanceledException>(() => SpdxExpressionParser.CheckLimits(expression, new() { MaxInputLength = 1 }, token));
            Assert.That(passing!.CancellationToken, Is.EqualTo(token));
            Assert.That(failing!.CancellationToken, Is.EqualTo(token));
        }
        [Test]
        public void DiagnosticJsonKeepsItsPreviousShapeAndDetailsCanBeExportedExplicitly() {
            var syntax = SpdxExpressionParser.Parse("MIT AND").Diagnostics.Single();
            Assert.That(syntax.Limit, Is.Null);
            var limit = SpdxExpressionParser.Parse("MIT", new() { MaxInputLength = 2 }).Diagnostics.Single();
            foreach(var diagnostic in new[] { syntax, limit }) {
                var json = JsonSerializer.SerializeToElement(diagnostic);
                var names = json.EnumerateObject().Select(property => property.Name);
                Assert.That(names, Is.EquivalentTo(new[] { "Code", "Severity", "Span", "Message" }));
            }
            var details = JsonSerializer.SerializeToElement(limit.Limit);
            Assert.That(details.GetProperty("Observed").GetInt32(), Is.EqualTo(3));
            Assert.That(details.GetProperty("Span").GetProperty("Length").GetInt32(), Is.EqualTo(3));
        }
        static SpdxParseOptions CreateOptions(SpdxParseLimitKind kind, int limit) {
            return kind switch {
                SpdxParseLimitKind.InputLength => new() { MaxInputLength = limit },
                SpdxParseLimitKind.IdentifierLength => new() { MaxIdentifierLength = limit },
                SpdxParseLimitKind.Tokens => new() { MaxTokens = limit },
                SpdxParseLimitKind.Nodes => new() { MaxNodes = limit },
                SpdxParseLimitKind.ParenthesisDepth => new() { MaxParenthesisDepth = limit },
                _ => throw new ArgumentOutOfRangeException(nameof(kind))
            };
        }
        static void AssertLimit(SpdxDiagnostic diagnostic, SpdxParseLimitKind kind, int maximum,
            int observed, SpdxParseLimitMeasurement measurement, int start, int length) {
            Assert.That(diagnostic, Is.Not.Null);
            Assert.That(diagnostic.Code, Is.EqualTo("SPDX_PARSE_LIMIT_EXCEEDED"));
            Assert.That(diagnostic.Severity, Is.EqualTo(SpdxDiagnosticSeverity.Error));
            Assert.That((diagnostic.Span.Start, diagnostic.Span.Length), Is.EqualTo((start, length)));
            var details = diagnostic.Limit;
            Assert.That(details, Is.Not.Null);
            Assert.That((details!.Kind, details.Limit, details.Observed, details.Measurement), Is.EqualTo((kind, maximum, observed, measurement)));
            Assert.That((details.Span.Start, details.Span.Length), Is.EqualTo((start, length)));
        }
    }
}
