using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>An immutable, ordered ranking of ordinary SPDX license IDs for new choices.</summary>
    public sealed class ComplianceLicensePreferences {
        readonly FrozenDictionary<string, int> ranks;
        /// <summary>Snapshots catalogue IDs in preference order, with rank zero first.</summary>
        /// <remarks>Input IDs are matched case-insensitively and stored with catalogue spelling. Ranking
        /// is independent of permission under any policy or profile.</remarks>
        /// <exception cref="ArgumentNullException">The input sequence is null.</exception>
        /// <exception cref="ArgumentException">An ID is unknown, deprecated, duplicated or is not an ordinary license ID.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public ComplianceLicensePreferences(IEnumerable<string> licenseIds, CancellationToken cancellationToken = default)
            : this(licenseIds, false, cancellationToken) {
        }
        internal ComplianceLicensePreferences(IEnumerable<string?> licenseIds, bool fromPolicy, CancellationToken token) {
            ArgumentNullException.ThrowIfNull(licenseIds);
            token.ThrowIfCancellationRequested();
            var ordered = ImmutableArray.CreateBuilder<string>();
            var byId = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach(string? id in licenseIds) {
                token.ThrowIfCancellationRequested();
                if(id is null || !SpdxLicenseRegistry.Default.TryGetLicense(id, out var entry) || entry.IsDeprecated)
                    throw Invalid($"Expected a known, nondeprecated SPDX license ID, got '{id}'.", fromPolicy);
                if(!byId.TryAdd(entry.Identifier, ordered.Count))
                    throw Invalid($"Duplicate preference for '{entry.Identifier}'.", fromPolicy);
                ordered.Add(entry.Identifier);
            }
            LicenseIds = ordered.ToImmutable();
            ranks = byId.ToFrozenDictionary(StringComparer.Ordinal);
            token.ThrowIfCancellationRequested();
        }
        /// <summary>Gets the empty ranking, which disables recommendations.</summary>
        public static ComplianceLicensePreferences Empty { get; } = new([]);
        /// <summary>Gets the canonical SPDX IDs in preference order. The zero-based index gives the rank.</summary>
        public ImmutableArray<string> LicenseIds { get; }
        internal bool TryRank(string canonicalId, out int rank) {
            return ranks.TryGetValue(canonicalId, out rank);
        }
        static Exception Invalid(string message, bool fromPolicy) {
            return fromPolicy ? CompliancePolicy.Invalid($"preferredLicenses: {message}") : new ArgumentException(message, "licenseIds");
        }
    }
}
