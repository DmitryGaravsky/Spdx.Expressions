using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Text;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>The remaining expression after a successfully bound batch of OR choices.</summary>
    public sealed class OrSelectionApplication {
        OrSelectionApplication(SpdxParsedExpression expression, OrSelectionNode root, ImmutableArray<SpdxOrExpression> openChoices) {
            Expression = expression;
            Root = root;
            OpenChoices = openChoices;
        }
        /// <summary>Gets the complete original expression, including discarded alternatives.</summary>
        public SpdxParsedExpression Expression { get; }
        /// <summary>Gets the root of the residual view.</summary>
        public OrSelectionNode Root { get; }
        /// <summary>Gets the remaining OR nodes in depth-first pre-order, including those below open alternatives.</summary>
        public ImmutableArray<SpdxOrExpression> OpenChoices { get; }
        /// <summary>Formats the residual expression with normalized operator spacing and all surviving explicit groups.</summary>
        /// <remarks>Identifiers, reference components, plus and exceptions keep their original spelling.
        /// Node spans continue to address <see cref="Expression"/>, independently of this formatted text.</remarks>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public string FormatResidual(CancellationToken cancellationToken = default) {
            var output = new StringBuilder();
            Append(Root, output, Expression.SourceText, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            return output.ToString();
        }
        internal static OrSelectionApplication Create(SpdxParsedExpression expression,
            Dictionary<(int Start, int Length), int> selections, CancellationToken token, EvidenceBudget? budget = null) {
            var open = ImmutableArray.CreateBuilder<SpdxOrExpression>();
            var root = Retain(expression.Root);
            token.ThrowIfCancellationRequested();
            return new(expression, root, open.ToImmutable());
            OrSelectionNode Retain(SpdxExpressionNode original) {
                token.ThrowIfCancellationRequested();
                budget?.TakeWork(span: original.Span);
                switch(original) {
                    case SpdxOrExpression or:
                        if(selections.TryGetValue((or.Span.Start, or.Span.Length), out int index))
                            return Retain(or.Operands[index]);
                        budget?.TakeWork(span: or.Span);
                        open.Add(or);
                        return RetainOperands(or, or.Operands);
                    case SpdxAndExpression and:
                        return RetainOperands(and, and.Operands);
                    case SpdxGroupExpression group:
                        return new(group, [Retain(group.Inner)]);
                    case SpdxWithExpression pair:
                        return new(pair, [Retain(pair.Operand)]);
                    default:
                        return new(original, []);
                }
            }
            OrSelectionNode RetainOperands(SpdxExpressionNode original, IReadOnlyList<SpdxExpressionNode> operands) {
                budget?.TakeWork(operands.Count, original.Span);
                var children = ImmutableArray.CreateBuilder<OrSelectionNode>(operands.Count);
                foreach(var operand in operands)
                    children.Add(Retain(operand));
                return new(original, children.MoveToImmutable());
            }
        }
        static void Append(OrSelectionNode node, StringBuilder output, string text, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            switch(node.Original) {
                case SpdxGroupExpression:
                    // OR nodes can only occur at the root or inside a group; retaining the groups preserves precedence.
                    output.Append('(');
                    Append(node.Children[0], output, text, token);
                    output.Append(')');
                    break;
                case SpdxWithExpression pair:
                    Append(node.Children[0], output, text, token);
                    output.Append(" WITH ");
                    AppendSource(pair.ExceptionSpan, output, text, token);
                    break;
                case SpdxAndExpression or SpdxOrExpression:
                    string separator = node.Original is SpdxAndExpression ? " AND " : " OR ";
                    for(int i = 0; i < node.Children.Length; i++) {
                        if(i > 0)
                            output.Append(separator);
                        Append(node.Children[i], output, text, token);
                    }
                    break;
                default:
                    AppendSource(node.Original.Span, output, text, token);
                    break;
            }
        }
        static void AppendSource(SpdxSourceSpan span, StringBuilder output, string text, CancellationToken token) {
            const int chunkLength = 1024;
            int offset = span.Start;
            int remaining = span.Length;
            while(remaining > 0) {
                token.ThrowIfCancellationRequested();
                int count = Math.Min(remaining, chunkLength);
                output.Append(text, offset, count);
                offset += count;
                remaining -= count;
            }
        }
    }
    /// <summary>A surviving occurrence and its projected children in the residual expression.</summary>
    public sealed class OrSelectionNode {
        internal OrSelectionNode(SpdxExpressionNode original, ImmutableArray<OrSelectionNode> children) {
            Original = original;
            Children = children;
        }
        /// <summary>Gets the original syntax node, with its source span and original children.</summary>
        public SpdxExpressionNode Original { get; }
        /// <summary>Gets the surviving children in original operand order, with selected ORs replaced by their chosen routes.</summary>
        public ImmutableArray<OrSelectionNode> Children { get; }
    }
}
