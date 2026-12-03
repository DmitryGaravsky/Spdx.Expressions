using System;
using System.Collections.Generic;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class ConclusionComparer(ComplianceExpressionSource declaration, ComplianceExpressionSource conclusion,
        SpdxLicenseRegistry registry, CancellationToken token) {
        readonly bool sharedScope = declaration.Document is not null &&
            string.Equals(declaration.Document, conclusion.Document, StringComparison.Ordinal);
        internal ConclusionComparison Compare(ConclusionSelection? selection, bool rejected,
            Dictionary<(int Start, int Length), int>? bound, bool admitted) {
            var original = ConclusionOriginalMatch.NotCompared;
            if(admitted)
                original = CompareTrees(new(declaration.Expression.Root), new(conclusion.Expression.Root));
            if(rejected)
                return Result(ConclusionRelationship.SelectionRejected);
            var residual = bound is null ? null : OrSelectionApplication.Create(declaration.Expression, bound, token);
            if(!admitted)
                return Result(ConclusionRelationship.NotCompared, residual);
            if(residual is not null) {
                var match = bound!.Count == 0 ? original : CompareTrees(new(residual.Root.Original, residual.Root), new(conclusion.Expression.Root));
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
            var target = WithoutGroups(new(conclusion.Expression.Root));
            var root = WithoutGroups(new(declaration.Expression.Root));
            if(IsOperator(target.Syntax.Kind)) {
                var relationship = CanChangeCompound(root, target.Syntax.Kind) ? ConclusionRelationship.SelectionRequired
                    : ConclusionRelationship.Incompatible;
                return Result(relationship);
            }
            var path = new List<OrSelection>();
            OrSelection[]? first = null;
            bool scopeUnverified = false;
            if(FindRoute(root) > 1)
                return Result(ConclusionRelationship.AmbiguousSelection);
            if(first is null)
                return Result(scopeUnverified ? ConclusionRelationship.ReferenceScopeUnverified : ConclusionRelationship.Incompatible);
            var inferred = new ConclusionSelection(declaration.Key, new(declaration.Expression.SourceText, first, token));
            var application = inferred.Selections.ApplySelections(declaration.Expression, token);
            return Result(ConclusionRelationship.UniqueSelection, application, inferred);
            // Each matching leaf is a distinct source route, even when its spelling is repeated.
            int FindRoute(Node candidate) {
                candidate = WithoutGroups(candidate);
                if(candidate.Syntax is SpdxAndExpression)
                    return 0;
                if(candidate.Syntax is SpdxOrExpression or) {
                    int matches = 0;
                    for(int i = 0; i < or.Operands.Count; i++) {
                        path.Add(new(or.Span, i));
                        matches += FindRoute(new(or.Operands[i]));
                        path.RemoveAt(path.Count - 1);
                        if(matches >= 2)
                            break;
                    }
                    return matches;
                }
                var match = CompareAtoms(candidate.Syntax, target.Syntax);
                scopeUnverified |= match == ConclusionOriginalMatch.ReferenceScopeUnverified;
                if(match != ConclusionOriginalMatch.Equal)
                    return 0;
                first ??= path.ToArray();
                return 1;
            }
            ConclusionComparison Result(ConclusionRelationship relationship, OrSelectionApplication? view = null,
                ConclusionSelection? inference = null) {
                token.ThrowIfCancellationRequested();
                return new(declaration, conclusion, registry.Identity, original, relationship, selection, inference, view);
            }
        }
        bool CanChangeCompound(Node root, SpdxExpressionKind target) {
            if(root.Syntax is SpdxAndExpression) {
                if(target != SpdxExpressionKind.And)
                    return false;
                foreach(var node in root.Syntax.EnumerateNodes(token)) {
                    if(node is SpdxOrExpression)
                        return true;
                }
            }
            if(root.Syntax is SpdxOrExpression or) {
                // A changed root OR must select one direct operand before any descendant can change.
                foreach(var operand in or.Operands) {
                    var child = WithoutGroups(new(operand));
                    if(child.Syntax.Kind == target ||
                        (child.Syntax.Kind == SpdxExpressionKind.Or && CanChangeCompound(child, target)))
                        return true;
                }
            }
            return false;
        }
        ConclusionOriginalMatch CompareTrees(Node left, Node right) {
            using(var leftParts = Parts(left).GetEnumerator())
            using(var rightParts = Parts(right).GetEnumerator()) {
                var result = ConclusionOriginalMatch.Equal;
                while(leftParts.MoveNext()) {
                    if(!rightParts.MoveNext())
                        return ConclusionOriginalMatch.Different;
                    var first = leftParts.Current;
                    var second = rightParts.Current;
                    if(first.Kind != second.Kind || first.End != second.End)
                        return ConclusionOriginalMatch.Different;
                    if(IsOperator(first.Kind))
                        continue;
                    var atom = CompareAtoms(first.Syntax, second.Syntax);
                    if(atom == ConclusionOriginalMatch.Different)
                        return atom;
                    if(atom == ConclusionOriginalMatch.ReferenceScopeUnverified)
                        result = atom;
                }
                return rightParts.MoveNext() ? ConclusionOriginalMatch.Different : result;
            }
        }
        IEnumerable<Part> Parts(Node root) {
            var stack = new Stack<Frame>();
            stack.Push(new(WithoutGroups(root), null, 0));
            while(stack.TryPop(out var frame)) {
                token.ThrowIfCancellationRequested();
                var node = frame.Node;
                var kind = node.Syntax.Kind;
                if(!IsOperator(kind)) {
                    yield return new(kind, node.Syntax, false);
                    continue;
                }
                // Omit delimiters for adjacent identical associative operators. Original operand indices stay untouched.
                bool delimited = frame.Parent != kind;
                if(frame.Next == 0 && delimited)
                    yield return new(kind, node.Syntax, false);
                if(node.TryChild(frame.Next, out var child)) {
                    stack.Push(frame with { Next = frame.Next + 1 });
                    stack.Push(new(WithoutGroups(child), kind, 0));
                }
                else if(delimited)
                    yield return new(kind, node.Syntax, true);
            }
        }
        Node WithoutGroups(Node node) {
            token.ThrowIfCancellationRequested();
            while(node.Syntax is SpdxGroupExpression) {
                node.TryChild(0, out node);
                token.ThrowIfCancellationRequested();
            }
            return node;
        }
        static bool IsOperator(SpdxExpressionKind kind) {
            return kind is SpdxExpressionKind.And or SpdxExpressionKind.Or;
        }
        ConclusionOriginalMatch CompareAtoms(SpdxExpressionNode first, SpdxExpressionNode second) {
            if(first.Kind != second.Kind)
                return ConclusionOriginalMatch.Different;
            if(first is SpdxWithExpression leftPair && second is SpdxWithExpression rightPair) {
                if(!SameExceptions(leftPair.ExceptionIdentifier, rightPair.ExceptionIdentifier))
                    return ConclusionOriginalMatch.Different;
                first = leftPair.Operand;
                second = rightPair.Operand;
            }
            if(first is SpdxLicenseExpression left && second is SpdxLicenseExpression right &&
                left.OrLater == right.OrLater && SameLicenses(left.Identifier, right.Identifier))
                return ConclusionOriginalMatch.Equal;
            if(first is SpdxReferenceExpression leftReference && second is SpdxReferenceExpression rightReference &&
                leftReference.DocumentId == rightReference.DocumentId && leftReference.LicenseId == rightReference.LicenseId)
                return sharedScope ? ConclusionOriginalMatch.Equal : ConclusionOriginalMatch.ReferenceScopeUnverified;
            return ConclusionOriginalMatch.Different;
        }
        bool SameLicenses(string first, string second) {
            return first == second ||
                (registry.TryGetLicense(first, out var left) && registry.TryGetLicense(second, out var right) && left.Identifier == right.Identifier);
        }
        bool SameExceptions(string first, string second) {
            return first == second ||
                (registry.TryGetException(first, out var left) && registry.TryGetException(second, out var right) && left.Identifier == right.Identifier);
        }
        readonly record struct Frame(Node Node, SpdxExpressionKind? Parent, int Next);
        readonly record struct Part(SpdxExpressionKind Kind, SpdxExpressionNode Syntax, bool End);
        readonly record struct Node(SpdxExpressionNode Syntax, OrSelectionNode? Residual = null) {
            internal bool TryChild(int index, out Node child) {
                if(Residual is { } view) {
                    if(index < view.Children.Length) {
                        var next = view.Children[index];
                        child = new(next.Original, next);
                        return true;
                    }
                }
                else {
                    if(Syntax is SpdxGroupExpression group && index == 0) {
                        child = new(group.Inner);
                        return true;
                    }
                    var operands = Syntax switch {
                        SpdxOrExpression or => or.Operands,
                        SpdxAndExpression and => and.Operands,
                        _ => null
                    };
                    if(operands is not null && index < operands.Count) {
                        child = new(operands[index]);
                        return true;
                    }
                }
                child = default;
                return false;
            }
        }
    }
}
