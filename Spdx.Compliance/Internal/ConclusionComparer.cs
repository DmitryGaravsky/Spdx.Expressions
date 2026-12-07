using System.Collections.Generic;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class ConclusionComparer(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
        SpdxLicenseRegistry registry, CancellationToken token, EvidenceBudget? budget = null) {
        readonly ExpressionStructureComparer structure = new(declaration.Document, conclusion.Document, registry, token, budget);
        internal ConclusionComparison Compare(ConclusionSelection? selection, bool rejected,
            Dictionary<(int Start, int Length), int>? bound, bool admitted) {
            var original = ConclusionOriginalMatch.NotCompared;
            if(admitted)
                original = structure.Compare(declaration.Expression.Root, conclusion.Expression.Root);
            if(rejected)
                return Result(ConclusionRelationship.SelectionRejected);
            var residual = CreateApplication(bound);
            if(!admitted)
                return Result(ConclusionRelationship.NotCompared, residual);
            if(residual is not null) {
                var match = bound!.Count == 0 ? original : structure.Compare(residual.Root, conclusion.Expression.Root);
                var relationship = match switch {
                    ConclusionOriginalMatch.Equal => ConclusionRelationship.ExplicitSelection,
                    ConclusionOriginalMatch.ReferenceScopeUnverified => ConclusionRelationship.ReferenceScopeUnverified,
                    _ => ConclusionRelationship.Incompatible
                };
                return Result(relationship, residual);
            }
            if(original == ConclusionOriginalMatch.Equal)
                return Result(ConclusionRelationship.Equivalent);
            if(original == ConclusionOriginalMatch.ReferenceScopeUnverified)
                return Result(ConclusionRelationship.ReferenceScopeUnverified);
            var target = structure.WithoutGroups(conclusion.Expression.Root);
            if(target.Kind is SpdxExpressionKind.And or SpdxExpressionKind.Or) {
                var root = structure.WithoutGroups(declaration.Expression.Root);
                var relationship = CanChangeCompound(root, target.Kind) ? ConclusionRelationship.SelectionRequired
                    : ConclusionRelationship.Incompatible;
                return Result(relationship);
            }
            var path = new List<OrSelection>();
            OrSelection[]? first = null;
            bool scopeUnverified = false;
            if(FindRoute(declaration.Expression.Root) > 1)
                return Result(ConclusionRelationship.AmbiguousSelection);
            if(first is null)
                return Result(scopeUnverified ? ConclusionRelationship.ReferenceScopeUnverified : ConclusionRelationship.Incompatible);
            var inferred = new ConclusionSelection(declaration.Key, new(declaration.Expression.SourceText, first, token));
            var inference = ComplianceEngine.BindSelection(inferred, declaration.Key, declaration.Expression.SourceText,
                declaration.Expression, false, token, budget);
            var application = CreateApplication(inference.Entries);
            return Result(ConclusionRelationship.UniqueSelection, application, inferred);
            // Each matching leaf is a distinct source route, even when its spelling is repeated.
            int FindRoute(SpdxExpressionNode candidate) {
                candidate = structure.WithoutGroups(candidate);
                if(candidate is SpdxAndExpression)
                    return 0;
                if(candidate is SpdxOrExpression or) {
                    int matches = 0;
                    for(int i = 0; i < or.Operands.Count; i++) {
                        token.ThrowIfCancellationRequested();
                        budget?.TakeWork();
                        path.Add(new(or.Span, i));
                        matches += FindRoute(or.Operands[i]);
                        path.RemoveAt(path.Count - 1);
                        if(matches >= 2)
                            break;
                    }
                    return matches;
                }
                var match = structure.CompareAtoms(candidate, target);
                scopeUnverified |= match == ConclusionOriginalMatch.ReferenceScopeUnverified;
                if(match != ConclusionOriginalMatch.Equal)
                    return 0;
                if(first is null) {
                    budget?.TakeWork(path.Count);
                    first = path.ToArray();
                }
                return 1;
            }
            ConclusionComparison Result(ConclusionRelationship relationship, OrSelectionApplication? view = null,
                ConclusionSelection? inference = null) {
                token.ThrowIfCancellationRequested();
                return new(declaration, conclusion, registry.Identity, original, relationship, selection, inference, view);
            }
        }
        OrSelectionApplication? CreateApplication(Dictionary<(int, int), int>? entries) {
            if(entries is null)
                return null;
            try {
                return OrSelectionApplication.Create(declaration.Expression, entries, token, budget);
            }
            catch(EvidenceLimitException error) {
                error.SourceKey = declaration.Key;
                throw;
            }
        }
        bool CanChangeCompound(SpdxExpressionNode root, SpdxExpressionKind target) {
            if(root is SpdxAndExpression) {
                if(target != SpdxExpressionKind.And)
                    return false;
                foreach(var node in root.EnumerateNodes(token)) {
                    budget?.TakeWork();
                    if(node is SpdxOrExpression)
                        return true;
                }
            }
            if(root is SpdxOrExpression or) {
                // A changed root OR must select one direct operand before any descendant can change.
                foreach(var operand in or.Operands) {
                    budget?.TakeWork();
                    var child = structure.WithoutGroups(operand);
                    if(child.Kind == target ||
                        (child.Kind == SpdxExpressionKind.Or && CanChangeCompound(child, target)))
                        return true;
                }
            }
            return false;
        }
    }
}
