using System;
using System.Linq;
using System.Threading;
using NUnit.Framework;
using Spdx.Expressions;
using static Spdx.Compliance.ConclusionRelationship;

namespace Spdx.Compliance.Tests {
    [TestFixture]
    public sealed class ConclusionComparisonTests {
        const string Nested = "(Apache-2.0 OR (MIT OR GPL-3.0-only))";
        const string Independent = "(MIT OR GPL-3.0-only) AND (Apache-2.0 OR ISC)";
        [TestCase(" ((mit) AND (Apache-2.0 AND MIT))\r\n", "MIT AND apache-2.0 AND MIT", Equivalent)]
        [TestCase("(MIT OR (Apache-2.0 OR MIT))", "(MIT OR Apache-2.0) OR MIT", Equivalent)]
        [TestCase("MIT AND Apache-2.0", "Apache-2.0 AND MIT", Incompatible)]
        [TestCase("(MIT OR ISC) AND Apache-2.0", "MIT OR (ISC AND Apache-2.0)", Incompatible)]
        [TestCase("MIT OR Apache-2.0", "Apache-2.0 OR MIT", Incompatible)]
        [TestCase("MIT AND MIT", "MIT", Incompatible)]
        [TestCase("MIT OR MIT", "MIT", AmbiguousSelection)]
        [TestCase("((MIT) OR Apache-2.0) OR (MIT AND MIT)", "MIT", UniqueSelection)]
        [TestCase("(MIT OR Apache-2.0) AND MIT", "MIT OR Apache-2.0", Incompatible)]
        [TestCase("MIT OR (MIT AND Apache-2.0)", "MIT AND Apache-2.0", SelectionRequired)]
        [TestCase("MIT OR (ISC OR (MIT AND Apache-2.0))", "MIT AND Apache-2.0", SelectionRequired)]
        [TestCase("MIT OR ISC", "MIT OR Apache-2.0", Incompatible)]
        [TestCase("MIT OR ISC", "MIT AND Apache-2.0", Incompatible)]
        [TestCase("MIT OR (ISC OR Apache-2.0)", "ISC OR Apache-2.0", SelectionRequired)]
        [TestCase("MIT OR (MIT+)", "MIT+", UniqueSelection)]
        [TestCase("MIT+ OR Apache-2.0", "MIT", Incompatible)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0 OR Apache-2.0", "GPL-2.0-only", Incompatible)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0 OR Apache-2.0", "gpl-2.0-only WITH classpath-exception-2.0", UniqueSelection)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-or-later WITH Classpath-exception-2.0", Incompatible)]
        [TestCase("GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH LLVM-exception", Incompatible)]
        [TestCase("GPL-2.0-only WITH Unknown-Exception OR Apache-2.0", "gpl-2.0-only WITH unknown-exception", Incompatible)]
        [TestCase("Unknown-Term OR MIT", "Unknown-Term", UniqueSelection)]
        [TestCase("Unknown-Term OR MIT", "unknown-term", Incompatible)]
        public void ComparesOrderedOriginalTerms(string left, string right, ConclusionRelationship expected) {
            var declaration = Source("declared", left);
            var conclusion = Source("concluded", right);
            var registry = SpdxLicenseRegistry.Default;
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, registry);
            Assert.That(result.Registry, Is.SameAs(registry.Identity));
            Assert.That(result.Declaration, Is.SameAs(declaration));
            Assert.That(result.Conclusion, Is.SameAs(conclusion));
            Assert.That(result.Relationship, Is.EqualTo(expected));
            Assert.That(result.OriginalMatch, Is.EqualTo(expected == Equivalent ? ConclusionOriginalMatch.Equal : ConclusionOriginalMatch.Different));
        }
        [TestCase("A", "A", "LicenseRef-Example", UniqueSelection)]
        [TestCase("A", "A", "LicenseRef-example", Incompatible)]
        [TestCase("A", "B", "LicenseRef-Example", ReferenceScopeUnverified)]
        [TestCase(null, null, "LicenseRef-Example", ReferenceScopeUnverified)]
        [TestCase("A", "A", "DocumentRef-Other:LicenseRef-Example", Incompatible)]
        public void ReferenceIdentityRequiresExactComponentsAndCommonScope(string? left, string? right, string target,
            ConclusionRelationship expected) {
            var declaration = Source("declared", "MIT OR LicenseRef-Example", left);
            var conclusion = Source("concluded", target, right);
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            Assert.That(result.Relationship, Is.EqualTo(expected));
            Assert.That(result.InferredSelection, expected == UniqueSelection ? Is.Not.Null : Is.Null);
        }
        [TestCase("Doc", "DocumentRef-Target:LicenseRef-X WITH llvm-exception", Equivalent, ConclusionOriginalMatch.Equal)]
        [TestCase("doc", "DocumentRef-Target:LicenseRef-X WITH llvm-exception", ReferenceScopeUnverified,
            ConclusionOriginalMatch.ReferenceScopeUnverified)]
        [TestCase("doc", "DocumentRef-Target:LicenseRef-X WITH Classpath-exception-2.0", Incompatible, ConclusionOriginalMatch.Different)]
        [TestCase("Doc", "DocumentRef-target:LicenseRef-X WITH llvm-exception", Incompatible, ConclusionOriginalMatch.Different)]
        public void ReferencePairsCompareExceptionAndOrdinalScopeIndependently(string scope, string text,
            ConclusionRelationship relationship, ConclusionOriginalMatch original) {
            var declaration = Source("declared", "DocumentRef-Target:LicenseRef-X WITH LLVM-exception", "Doc");
            var conclusion = Source("concluded", text, scope);
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            Assert.That(result.OriginalMatch, Is.EqualTo(original));
            Assert.That(result.Relationship, Is.EqualTo(relationship));
            Assert.That(result.InferredSelection, Is.Null);
        }
        [Test]
        public void UsesTheCallerRegistryForBothCatalogueRoles() {
            byte[] licenses = """
                {"licenseListVersion":"test","licenses":[{"licenseId":"Custom-Term","isDeprecatedLicenseId":false}]}
                """u8.ToArray();
            byte[] exceptions = """
                {"licenseListVersion":"test","exceptions":[{"licenseExceptionId":"Custom-Exception","isDeprecatedLicenseId":false}]}
                """u8.ToArray();
            var loaded = SpdxLicenseRegistry.Load(licenses, exceptions);
            Assert.That(loaded.Status, Is.EqualTo(SpdxRegistryLoadStatus.Success));
            var declaration = Source("declared", "Custom-Term WITH Custom-Exception OR MIT");
            var conclusion = Source("concluded", "custom-term WITH custom-exception");
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, loaded.Registry!);
            Assert.That(result.Relationship, Is.EqualTo(UniqueSelection));
            Assert.That(result.Registry, Is.SameAs(loaded.Registry!.Identity));
            var embedded = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            Assert.That(embedded.Relationship, Is.EqualTo(Incompatible));
        }
        [Test]
        public void ScopeFailureDoesNotHideASeparateStructuralDifference() {
            var declaration = Source("declared", "DocumentRef-X:LicenseRef-Y AND MIT", "A");
            var conclusion = Source("concluded", "DocumentRef-X:LicenseRef-Y AND ISC", "B");
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            Assert.That(result.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.Relationship, Is.EqualTo(Incompatible));
            var sameTerms = Source("concluded", "DocumentRef-X:LicenseRef-Y AND MIT", "B");
            result = ComplianceEngine.CompareConclusion(declaration, sameTerms, SpdxLicenseRegistry.Default);
            Assert.That(result.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.ReferenceScopeUnverified));
            Assert.That(result.Relationship, Is.EqualTo(ReferenceScopeUnverified));
        }
        [Test]
        public void InferredPathAndResidualUseNestedOriginalCoordinates() {
            var declaration = Source("declared", Nested);
            var conclusion = Source("concluded", "MIT");
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default);
            Assert.That(result.Relationship, Is.EqualTo(UniqueSelection));
            var inferred = result.InferredSelection!;
            Assert.That(inferred.SourceKey, Is.EqualTo("declared"));
            Assert.That(inferred.Selections.SourceText, Is.EqualTo(Nested));
            Assert.That(inferred.Selections.Selections, Is.EqualTo(new OrSelection[] { new(1, 35, 1), new(16, 19, 0) }));
            Assert.That(result.Residual!.FormatResidual(), Is.EqualTo("((MIT))"));
            Assert.That(result.Residual.Root.Children[0].Children[0].Original.Span.Start, Is.EqualTo(16));
            var replay = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default, inferred);
            Assert.That(replay.Relationship, Is.EqualTo(ExplicitSelection));
            Assert.That(replay.Residual!.OpenChoices, Is.Empty);
        }
        [Test]
        public void BindsBeforeComparisonAndDistinguishesOriginalAndResidualAgreement() {
            var declaration = Source("declared", Independent);
            var same = Source("concluded", Independent);
            var compound = Source("concluded", "MIT AND (Apache-2.0 OR ISC)");
            var selected = Selection("declared", Independent, new OrSelection(1, 19, 0));
            var original = ComplianceEngine.CompareConclusion(declaration, same, SpdxLicenseRegistry.Default, selected);
            Assert.That(original.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
            Assert.That(original.Relationship, Is.EqualTo(Incompatible));
            var result = ComplianceEngine.CompareConclusion(declaration, compound, SpdxLicenseRegistry.Default, selected);
            Assert.That(result.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Different));
            Assert.That(result.Relationship, Is.EqualTo(ExplicitSelection));
            Assert.That(result.Residual!.FormatResidual(), Is.EqualTo("(MIT) AND (Apache-2.0 OR ISC)"));
            Assert.That(result.Residual.OpenChoices.Single().Span.Start, Is.EqualTo(27));
            Assert.That(result.Residual.OpenChoices.Single().Span.Length, Is.EqualTo(17));
            var empty = Selection("declared", Independent);
            var noSearch = ComplianceEngine.CompareConclusion(declaration, compound, SpdxLicenseRegistry.Default, empty);
            Assert.That(noSearch.Relationship, Is.EqualTo(Incompatible));
            Assert.That(noSearch.SuppliedSelection, Is.SameAs(empty));
            Assert.That(noSearch.InferredSelection, Is.Null);
        }
        [Test]
        public void RejectsWrongOccurrenceStaleDuplicateAndInactiveBatchesAtomically() {
            var declaration = Source("declared", Nested);
            var conclusion = Source("concluded", Nested);
            var batches = new[] {
                Selection("concluded", Nested, new OrSelection(1, 35, 1)),
                Selection("declared", Nested + " ", new OrSelection(1, 35, 1)),
                Selection("declared", Nested, new OrSelection(1, 34, 1)),
                Selection("declared", Nested, new OrSelection(1, 35, 0), new OrSelection(16, 19, 0)),
                Selection("declared", Nested, new OrSelection(1, 35, 1), new OrSelection(1, 35, 1)),
                Selection("declared", Nested, new OrSelection(1, 35, 2))
            };
            foreach(var batch in batches) {
                var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default, batch);
                Assert.That(result.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
                Assert.That(result.Relationship, Is.EqualTo(SelectionRejected));
                Assert.That(result.SuppliedSelection, Is.SameAs(batch));
                Assert.That(result.InferredSelection, Is.Null);
                Assert.That(result.Residual, Is.Null);
            }
        }
        [TestCase("Declared", "MIT OR ISC", ExplicitSelection)]
        [TestCase("declared", "MIT OR ISC", SelectionRejected)]
        [TestCase("Declared", "mit OR ISC", SelectionRejected)]
        public void AnEmptyBatchStillBindsToTheExactSourceAndKeepsItsChoiceOpen(string key, string text,
            ConclusionRelationship relationship) {
            var declaration = Source("Declared", "MIT OR ISC");
            var conclusion = Source("concluded", "(mit OR ISC)");
            var batch = Selection(key, text);
            var result = ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default, batch);
            Assert.That(result.OriginalMatch, Is.EqualTo(ConclusionOriginalMatch.Equal));
            Assert.That(result.Relationship, Is.EqualTo(relationship));
            Assert.That(result.SuppliedSelection, Is.SameAs(batch));
            Assert.That(result.InferredSelection, Is.Null);
            if(relationship == SelectionRejected) {
                Assert.That(result.Residual, Is.Null);
                return;
            }
            Assert.That(result.Residual!.Root.Original, Is.SameAs(declaration.Expression.Root));
            Assert.That(result.Residual.OpenChoices.Single(), Is.SameAs(declaration.Expression.Root));
            Assert.That(result.Residual.FormatResidual(), Is.EqualTo("MIT OR ISC"));
        }
        [Test]
        public void ComparesFlatChainsAndIndependentChoicesWithoutEnumeratingProducts() {
            string alternatives = string.Join(" OR ", Enumerable.Repeat("MIT", 2_000));
            string independent = string.Join(" AND ", Enumerable.Repeat("(MIT OR ISC)", 500));
            string target = string.Join(" AND ", Enumerable.Repeat("MIT", 500));
            var registry = SpdxLicenseRegistry.Default;
            var atomic = ComplianceEngine.CompareConclusion(Source("declared", alternatives), Source("concluded", "MIT"), registry);
            var compound = ComplianceEngine.CompareConclusion(Source("declared", independent), Source("concluded", target), registry);
            Assert.That(atomic.Relationship, Is.EqualTo(AmbiguousSelection));
            Assert.That(compound.Relationship, Is.EqualTo(SelectionRequired));
        }
        [Test]
        public void IdentityAndCancellationAreExplicit() {
            var declaration = Source("declared", "MIT");
            var conclusion = Source("concluded", "MIT");
            Assert.Throws<ArgumentException>(() => ComplianceEngine.CompareConclusion(declaration, declaration, SpdxLicenseRegistry.Default));
            using(var cancel = new CancellationTokenSource()) {
                cancel.Cancel();
                var error = Assert.Throws<OperationCanceledException>(() =>
                    ComplianceEngine.CompareConclusion(declaration, conclusion, SpdxLicenseRegistry.Default, cancellationToken: cancel.Token));
                Assert.That(error!.CancellationToken, Is.EqualTo(cancel.Token));
            }
        }
        internal static ComplianceExpressionSource Source(string key, string text, string? document = null) {
            var result = SpdxExpressionParser.Parse(text);
            Assert.That(result.Status, Is.EqualTo(SpdxParseStatus.Success));
            return new(key, result.Expression!, document);
        }
        internal static ConclusionSelection Selection(string key, string text, params OrSelection[] choices) {
            return new(key, new(text, choices));
        }
    }
}
