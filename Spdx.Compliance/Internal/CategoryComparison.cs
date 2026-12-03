using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;

namespace Spdx.Compliance {
    static class CategoryComparison {
        internal static HashSet<string> ReadExclusions(ImmutableArray<string> ids, string parameterName, CancellationToken token,
            ImmutableArray<string>.Builder? snapshot = null) {
            var ignored = new HashSet<string>(StringComparer.Ordinal);
            if(ids.IsDefaultOrEmpty)
                return ignored;
            foreach(string id in ids) {
                token.ThrowIfCancellationRequested();
                if(string.IsNullOrWhiteSpace(id) || id != id.Trim() || !ignored.Add(id)) {
                    const string message = "Ignored comparison categories must contain unique, nonempty IDs without outer whitespace.";
                    throw new ArgumentException(message, parameterName);
                }
                snapshot?.Add(id);
            }
            return ignored;
        }
    }
}
