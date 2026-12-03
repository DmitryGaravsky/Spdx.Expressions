using System;
using System.Linq;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class SelectionApplicationTests {
        const string Nested = "(Apache-2.0 OR (MIT OR GPL-3.0-only))";
        const string Independent = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR OFL-1.1)";
        [Test]
        public void AppliesNestedChoicesInCallerOrderAndRetainsOriginalOccurrence() {
            var syntax = Parse(Nested);
            var choices = new OrSelectionSet(Nested, [new(16, 19, 0), new(1, 35, 1)]);
            var result = choices.ApplySelections(syntax)!;
            var originalOuter = (SpdxOrExpression)((SpdxGroupExpression)syntax.Root).Inner;
            var originalInner = (SpdxOrExpression)((SpdxGroupExpression)originalOuter.Operands[1]).Inner;
            Assert.That(result.Expression, Is.SameAs(syntax));
            Assert.That(result.Root.Original, Is.SameAs(syntax.Root));
            Assert.That(result.Root.Children[0].Original, Is.SameAs(originalOuter.Operands[1]));
            Assert.That(result.Root.Children[0].Children[0].Original, Is.SameAs(originalInner.Operands[0]));
            var retained = result.Root.Children[0].Children[0].Original.Span;
            Assert.That((retained.Start, retained.Length), Is.EqualTo((16, 3)));
            Assert.That(result.FormatResidual(), Is.EqualTo("((MIT))"));
            Assert.That(result.OpenChoices, Is.Empty);
            var evaluated = ComplianceEngine.EvaluateParsed(syntax, Fixtures.Policy(), new() { OrSelections = choices });
            Assert.That(evaluated.Finding.Reason, Is.EqualTo(ComplianceReason.ChoiceAllowed));
        }
        [Test]
        public void KeepsUnselectedGroupsAndTheirOriginalChoiceCoordinates() {
            var syntax = Parse(Independent);
            var choices = new OrSelectionSet(Independent, [new(1, 19, 0)]);
            var result = choices.ApplySelections(syntax)!;
            string residual = result.FormatResidual();
            Assert.That(residual, Is.EqualTo("(MIT) AND (Apache-2.0 OR OFL-1.1)"));
            var residualRight = (SpdxGroupExpression)((SpdxAndExpression)Parse(residual).Root).Operands[1];
            Assert.That(residualRight.Inner, Is.TypeOf<SpdxOrExpression>());
            var originalRight = (SpdxGroupExpression)((SpdxAndExpression)syntax.Root).Operands[1];
            var open = result.OpenChoices.Single();
            Assert.That(open, Is.SameAs(originalRight.Inner));
            Assert.That((open.Span.Start, open.Span.Length), Is.EqualTo((27, 21)));
            var evaluated = ComplianceEngine.EvaluateParsed(syntax, Fixtures.Policy(), new() { OrSelections = choices });
            var action = evaluated.GetActionSummary().CurrentActions.Single();
            Assert.That(action.Kind, Is.EqualTo(ComplianceActionKind.RecordChoice));
            Assert.That(action.Span, Is.EqualTo(open.Span));
        }
        [Test]
        public void KeepsGroupedOpenOrWhenSelectingAnOuterOperand() {
            const string text = "(MIT OR Apache-2.0) OR ISC";
            var syntax = Parse(text);
            var choices = new OrSelectionSet(text, [new(0, 26, 0)]);
            var result = choices.ApplySelections(syntax)!;
            Assert.That(result.FormatResidual(), Is.EqualTo("(MIT OR Apache-2.0)"));
            var first = (SpdxGroupExpression)((SpdxOrExpression)syntax.Root).Operands[0];
            Assert.That(result.Root.Original, Is.SameAs(first));
            Assert.That(result.OpenChoices.Single(), Is.SameAs(first.Inner));
            Assert.That(result.OpenChoices[0].Span.Start, Is.EqualTo(1));
        }
        [Test]
        public void PreservesOriginalTermDetailsAndPrecedence() {
            const string text = " \r\n(mit OR (DocumentRef-Doc:LicenseRef-local\tWITH\tClasspath-exception-2.0 AND MIT+))\t";
            var syntax = Parse(text);
            const int outerStart = 4;
            int outerLength = text.Length - outerStart - 2;
            var result = new OrSelectionSet(text, [new(outerStart, outerLength, 1)]).ApplySelections(syntax)!;
            string residual = result.FormatResidual();
            Assert.That(residual, Is.EqualTo("((DocumentRef-Doc:LicenseRef-local WITH Classpath-exception-2.0 AND MIT+))"));
            var and = result.Root.Children[0].Children[0];
            var pair = (SpdxWithExpression)and.Children[0].Original;
            var reference = (SpdxReferenceExpression)and.Children[0].Children[0].Original;
            Assert.That(reference, Is.SameAs(pair.Operand));
            Assert.That(reference.Span.Start, Is.EqualTo(12));
            Assert.That(reference.DocumentId, Is.EqualTo("Doc"));
            Assert.That(reference.LicenseId, Is.EqualTo("local"));
            Assert.That(text.Substring(pair.ExceptionSpan.Start, pair.ExceptionSpan.Length), Is.EqualTo("Classpath-exception-2.0"));
            Assert.That(((SpdxLicenseExpression)and.Children[1].Original).OrLater, Is.True);
            Assert.That(Parse(residual).Root.EnumerateNodes().Select(node => node.Kind), Is.EqualTo(new[] {
                SpdxExpressionKind.Group, SpdxExpressionKind.Group, SpdxExpressionKind.And,
                SpdxExpressionKind.With, SpdxExpressionKind.Reference, SpdxExpressionKind.License
            }));
        }
        [Test]
        public void LeavesEveryOrOpenForAnEmptyBatchInSourceOrder() {
            const string text = "\r\n( mit\tOR (LicenseRef-X OR LicenseRef-x) )";
            var syntax = Parse(text);
            var result = new OrSelectionSet(text, []).ApplySelections(syntax)!;
            Assert.That(result.FormatResidual(), Is.EqualTo("(mit OR (LicenseRef-X OR LicenseRef-x))"));
            Assert.That(result.OpenChoices.Select(node => node.Span.Start), Is.EqualTo(new[] { 4, 12 }));
            Assert.That(result.OpenChoices, Is.EqualTo(syntax.Root.EnumerateNodes().OfType<SpdxOrExpression>()));
        }
        [TestCase(0, 0, 0)]
        [TestCase(1, 35, 0)]
        [TestCase(16, 19, 1)]
        [TestCase(16, 18, 0)]
        [TestCase(16, 19, -1)]
        [TestCase(16, 19, 2)]
        public void RejectsTheEntireBatchWhenOneEntryCannotBind(int start, int length, int index) {
            var syntax = Parse(Nested);
            var choices = new OrSelectionSet(Nested, [new(1, 35, 1), new(16, 19, 0), new(start, length, index)]);
            Assert.That(choices.ApplySelections(syntax), Is.Null);
        }
        [Test]
        public void RejectsStaleAndInactiveCoordinates() {
            var syntax = Parse(Nested);
            Assert.That(new OrSelectionSet(Nested, [new(16, 19, 0)]).ApplySelections(syntax), Is.Null);
            Assert.That(new OrSelectionSet(Nested, [new(16, 19, 0), new(1, 35, 0)]).ApplySelections(syntax), Is.Null);
            Assert.That(new OrSelectionSet(" " + Nested, []).ApplySelections(syntax), Is.Null);
            Assert.That(new OrSelectionSet(Nested.Replace("MIT", "mit", StringComparison.Ordinal), []).ApplySelections(syntax), Is.Null);
            Assert.That(new OrSelectionSet(Nested, [new(1, 35, 1), new(16, 18, 0)]).ApplySelections(syntax), Is.Null);
        }
        [Test]
        public void DistinguishesRepeatedOccurrencesAndObservesCancellation() {
            const string text = "MIT OR MIT";
            var syntax = Parse(text);
            var choices = new OrSelectionSet(text, [new(0, 10, 1)]);
            var result = choices.ApplySelections(syntax)!;
            Assert.That(result.FormatResidual(), Is.EqualTo("MIT"));
            Assert.That(result.Root.Original.Span.Start, Is.EqualTo(7));
            Assert.That(result.Root.Original, Is.SameAs(((SpdxOrExpression)syntax.Root).Operands[1]));
            using(var cancellation = new CancellationTokenSource()) {
                cancellation.Cancel();
                Assert.Throws<OperationCanceledException>(() => choices.ApplySelections(syntax, cancellation.Token));
                Assert.Throws<OperationCanceledException>(() => result.FormatResidual(cancellation.Token));
            }
        }
        [Test]
        public void ReplaysManyIndependentChoicesWithoutExpandingRoutes() {
            const int count = 1_000;
            const string term = "(MIT OR ISC)";
            const string separator = " AND ";
            string text = string.Join(separator, Enumerable.Repeat(term, count));
            int stride = term.Length + separator.Length;
            var choices = new OrSelectionSet(text, Enumerable.Range(0, count).Select(i => new OrSelection(i * stride + 1, 10, i % 2)));
            var result = choices.ApplySelections(Parse(text))!;
            Assert.That(result.OpenChoices, Is.Empty);
            Assert.That(result.Root.Children.Length, Is.EqualTo(count));
            Assert.That(result.Root.Children[^1].Children[0].Original.Span.Start, Is.EqualTo((count - 1) * stride + 8));
            string expected = string.Join(separator, Enumerable.Range(0, count).Select(i => i % 2 == 0 ? "(MIT)" : "(ISC)"));
            Assert.That(result.FormatResidual(), Is.EqualTo(expected));
        }
        static SpdxParsedExpression Parse(string source) {
            var parse = SpdxExpressionParser.Parse(source);
            Assert.That(parse.Status, Is.EqualTo(SpdxParseStatus.Success));
            return parse.Expression!;
        }
    }
}
