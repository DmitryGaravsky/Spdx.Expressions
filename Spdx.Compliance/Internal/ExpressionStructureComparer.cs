using System;
using System.Collections.Generic;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class ExpressionStructureComparer(string? leftDocument, string? rightDocument,
        SpdxLicenseRegistry registry, CancellationToken token, EvidenceBudget? budget = null) {
        readonly bool sharedScope = leftDocument is not null &&
            string.Equals(leftDocument, rightDocument, StringComparison.Ordinal);
        internal ConclusionOriginalMatch Compare(SpdxExpressionNode left, SpdxExpressionNode right) {
            return CompareTrees(new(left), new(right));
        }
        internal ConclusionOriginalMatch Compare(OrSelectionNode left, SpdxExpressionNode right) {
            return CompareTrees(new(left.Original, left), new(right));
        }
        internal SpdxExpressionNode WithoutGroups(SpdxExpressionNode node) {
            return WithoutGroups(new Node(node)).Syntax;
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
                budget?.TakeWork();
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
                budget?.TakeWork();
                node.TryChild(0, out node);
                token.ThrowIfCancellationRequested();
            }
            return node;
        }
        static bool IsOperator(SpdxExpressionKind kind) {
            return kind is SpdxExpressionKind.And or SpdxExpressionKind.Or;
        }
        internal ConclusionOriginalMatch CompareAtoms(SpdxExpressionNode first, SpdxExpressionNode second) {
            budget?.TakeWork();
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
