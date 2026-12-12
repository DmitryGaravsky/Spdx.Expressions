using System;
using System.Collections.Generic;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    enum SelectionBindingStatus { None, Bound, Unavailable, Rejected }
    readonly record struct SelectionBinding(Dictionary<(int Start, int Length), int>? Entries, SelectionBindingStatus Status) {
        const int ComparisonChunkLength = 4_096;
        internal bool Rejected => Status == SelectionBindingStatus.Rejected;
        internal bool Unavailable => Status == SelectionBindingStatus.Unavailable;
        internal static bool HasKnownMismatch(ConclusionSelection selection, string? expectedKey, string? sourceText,
            CancellationToken token) {
            return (expectedKey is not null && !Equal(selection.SourceKey, expectedKey, token)) ||
                HasKnownMismatch(selection.Selections, sourceText, token);
        }
        internal static bool HasKnownMismatch(OrSelectionSet selection, string? sourceText, CancellationToken token) {
            // A source that did not fit the admission budget can have no available text.
            return sourceText is not null && !Equal(selection.SourceText, sourceText, token);
        }
        internal static SelectionBinding Bind(ConclusionSelection? selection, string? expectedKey, string? sourceText,
            SpdxParsedExpression? expression, bool unavailable, CancellationToken token, EvidenceBudget? budget = null) {
            if(selection is null)
                return default;
            if(HasKnownMismatch(selection, expectedKey, sourceText, token))
                return new(null, SelectionBindingStatus.Rejected);
            try {
                return BindEntries(selection.Selections, sourceText, expression, unavailable, token, budget);
            }
            catch(EvidenceLimitException error) {
                error.SourceKey = expectedKey;
                throw;
            }
        }
        internal static SelectionBinding Bind(OrSelectionSet? selection, string? sourceText, SpdxParsedExpression? expression,
            bool unavailable, CancellationToken token, EvidenceBudget? budget = null) {
            if(selection is null)
                return default;
            if(HasKnownMismatch(selection, sourceText, token))
                return new(null, SelectionBindingStatus.Rejected);
            return BindEntries(selection, sourceText, expression, unavailable, token, budget);
        }
        static SelectionBinding BindEntries(OrSelectionSet selection, string? checkedText, SpdxParsedExpression? expression,
            bool unavailable, CancellationToken token, EvidenceBudget? budget) {
            if(expression is null)
                return new(null, unavailable ? SelectionBindingStatus.Unavailable : SelectionBindingStatus.Rejected);
            if(!ReferenceEquals(checkedText, expression.SourceText) && HasKnownMismatch(selection, expression.SourceText, token))
                return new(null, SelectionBindingStatus.Rejected);
            var entries = selection.BindEntries(expression, token, budget);
            return entries is null ? new(null, SelectionBindingStatus.Rejected) : new(entries, SelectionBindingStatus.Bound);
        }
        static bool Equal(string left, string right, CancellationToken token) {
            token.ThrowIfCancellationRequested();
            if(ReferenceEquals(left, right))
                return true;
            if(left.Length != right.Length)
                return false;
            // Text may exceed the parser ceiling. Compare the supplied strings without a copy and observe cancellation.
            for(int offset = 0; offset < left.Length;) {
                token.ThrowIfCancellationRequested();
                int length = Math.Min(ComparisonChunkLength, left.Length - offset);
                if(!left.AsSpan(offset, length).SequenceEqual(right.AsSpan(offset, length)))
                    return false;
                offset += length;
            }
            return true;
        }
    }
}
