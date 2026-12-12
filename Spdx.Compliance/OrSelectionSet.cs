using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>One choice for an OR occurrence in the original declaration.</summary>
    /// <param name="Start">Zero-based UTF-16 offset of the OR node.</param>
    /// <param name="Length">UTF-16 length of the OR node.</param>
    /// <param name="OperandIndex">Zero-based index in the full list of direct operands.</param>
    public readonly record struct OrSelection(int Start, int Length, int OperandIndex) {
        /// <summary>Creates a choice using the span of an OR finding.</summary>
        public OrSelection(SpdxSourceSpan span, int operandIndex) : this(span.Start, span.Length, operandIndex) {
        }
    }
    /// <summary>An immutable batch of choices bound to one exact declaration string.</summary>
    public sealed class OrSelectionSet {
        /// <summary>Maximum number of entries accepted in a batch, including repeats.</summary>
        public const int MaxEntries = 8_192;
        /// <summary>Snapshots the entries. Applying the batch validates their coordinates and active routes atomically.</summary>
        /// <exception cref="ArgumentOutOfRangeException">The batch exceeds <see cref="MaxEntries"/>.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public OrSelectionSet(string sourceText, IEnumerable<OrSelection> selections, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(sourceText);
            ArgumentNullException.ThrowIfNull(selections);
            cancellationToken.ThrowIfCancellationRequested();
            SourceText = sourceText;
            var entries = ImmutableArray.CreateBuilder<OrSelection>();
            foreach(var selection in selections) {
                cancellationToken.ThrowIfCancellationRequested();
                if(entries.Count == MaxEntries)
                    throw new ArgumentOutOfRangeException(nameof(selections), "The OR selection entry limit was exceeded.");
                entries.Add(selection);
            }
            cancellationToken.ThrowIfCancellationRequested();
            Selections = entries.ToImmutable();
        }
        /// <summary>Gets the exact original declaration, including spacing and casing.</summary>
        public string SourceText { get; }
        /// <summary>Gets the supplied entries in caller order.</summary>
        public ImmutableArray<OrSelection> Selections { get; }
        /// <summary>Applies this batch to the original syntax tree without evaluating a policy.</summary>
        /// <returns>A residual view built from the original nodes, or null if any entry or the source text fails to bind.</returns>
        /// <remarks>Every entry must address a distinct OR at its exact original span and select a direct operand
        /// within range. A choice below another OR requires the enclosing OR to select the route to that choice.
        /// An empty batch can bind to matching source and leaves all alternatives open.</remarks>
        /// <exception cref="ArgumentNullException">The expression is null.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public OrSelectionApplication? ApplySelections(SpdxParsedExpression expression, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(expression);
            var entries = Bind(expression, cancellationToken);
            return entries is null ? null : OrSelectionApplication.Create(expression, entries, cancellationToken);
        }
        internal Dictionary<(int Start, int Length), int>? Bind(SpdxParsedExpression expression, CancellationToken token) {
            return SelectionBinding.Bind(this, expression.SourceText, expression, unavailable: false, token).Entries;
        }
        internal Dictionary<(int Start, int Length), int>? BindEntries(SpdxParsedExpression expression, CancellationToken token,
            EvidenceBudget? budget) {
            token.ThrowIfCancellationRequested();
            budget?.TakeWork(Selections.Length);
            var entries = new Dictionary<(int, int), int>(Selections.Length);
            foreach(var selection in Selections) {
                token.ThrowIfCancellationRequested();
                if(!entries.TryAdd((selection.Start, selection.Length), selection.OperandIndex))
                    return null;
            }
            // Any unmatched entry was inactive, had no OR at its exact span, or had an invalid operand index.
            int matched = entries.Count == 0 ? 0 : CountActive(expression.Root, entries, token, budget);
            token.ThrowIfCancellationRequested();
            return matched == entries.Count ? entries : null;
        }
        internal static OrSelection? FindLegacyChoice(SpdxParsedExpression expression, string text, CancellationToken token) {
            var root = expression.Root;
            while(root is SpdxGroupExpression group) {
                token.ThrowIfCancellationRequested();
                root = group.Inner;
            }
            if(root is not SpdxOrExpression or)
                return null;
            int? selected = null;
            for(int index = 0; index < or.Operands.Count; index++) {
                token.ThrowIfCancellationRequested();
                var span = or.Operands[index].Span;
                if(!expression.SourceText.AsSpan(span.Start, span.Length).SequenceEqual(text))
                    continue;
                if(selected is not null)
                    return null;
                selected = index;
            }
            return selected is int operand ? new(or.Span, operand) : null;
        }
        static int CountActive(SpdxExpressionNode node, Dictionary<(int, int), int> entries, CancellationToken token, EvidenceBudget? budget) {
            token.ThrowIfCancellationRequested();
            budget?.TakeWork(span: node.Span);
            switch(node) {
                case SpdxGroupExpression group:
                    return CountActive(group.Inner, entries, token, budget);
                case SpdxAndExpression and:
                    int count = 0;
                    foreach(var operand in and.Operands)
                        count += CountActive(operand, entries, token, budget);
                    return count;
                case SpdxOrExpression disjunction when entries.TryGetValue((disjunction.Span.Start, disjunction.Span.Length),
                    out int index) && (uint)index < (uint)disjunction.Operands.Count:
                    return 1 + CountActive(disjunction.Operands[index], entries, token, budget);
                default:
                    return 0;
            }
        }
    }
}
