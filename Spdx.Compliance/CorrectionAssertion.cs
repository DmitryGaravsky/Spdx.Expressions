using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;

namespace Spdx.Compliance {
    /// <summary>A caller's correction claim for one occurrence, independent of its trusted identity.</summary>
    /// <param name="ArtifactKind">Declared artifact kind, compared ordinally.</param>
    /// <param name="Id">Claimed rule ID, or null if absent or ambiguous.</param>
    /// <param name="Source">Claimed catalog source label, or null if absent or ambiguous.</param>
    /// <param name="License">The asserted concluded license, when available.</param>
    public sealed record CorrectionAssertion(string ArtifactKind, string? Id, string? Source, CorrectionLicense? License);
    /// <summary>The exact concluded license asserted by a correction.</summary>
    /// <param name="Id">License ID, or null when the claim uses a name.</param>
    /// <param name="Name">License name, or null when the claim uses an ID.</param>
    /// <param name="Url">License URL as originally declared.</param>
    public sealed record CorrectionLicense(string? Id, string? Name, string? Url);
    /// <summary>An occurrence identity established by the caller outside the correction claim and catalog.</summary>
    public sealed class TrustedCorrectionSubject {
        /// <summary>Snapshots one nonempty exact identity tuple. All kind, key and value comparisons are ordinal.
        /// Supply a NuGet-compatible version when matching a rule with a version range.</summary>
        public TrustedCorrectionSubject(string artifactKind, IEnumerable<KeyValuePair<string, string>> identity,
            string? version = null, CancellationToken cancellationToken = default) {
            ArgumentException.ThrowIfNullOrWhiteSpace(artifactKind);
            ArgumentNullException.ThrowIfNull(identity);
            var facts = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach(var (key, value) in identity) {
                cancellationToken.ThrowIfCancellationRequested();
                if(string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(value) || !facts.TryAdd(key, value))
                    throw new ArgumentException("Identity keys must be unique and each key and value must be nonempty.", nameof(identity));
            }
            if(facts.Count == 0)
                throw new ArgumentException("Identity requires at least one key and value.", nameof(identity));
            cancellationToken.ThrowIfCancellationRequested();
            ArtifactKind = artifactKind;
            Identity = facts.ToFrozenDictionary(StringComparer.Ordinal);
            Version = version;
            IdentityKey = GetIdentityKey(facts, cancellationToken);
        }
        /// <summary>Gets the artifact kind established by the caller.</summary>
        public string ArtifactKind { get; }
        /// <summary>Gets the exact caller-established identity tuple.</summary>
        public IReadOnlyDictionary<string, string> Identity { get; }
        /// <summary>Gets the original caller-established version, when available.</summary>
        public string? Version { get; }
        internal string IdentityKey { get; }
        internal static string GetIdentityKey(IReadOnlyDictionary<string, string> identity, CancellationToken token) {
            var result = new StringBuilder();
            // Length prefixes preserve distinct tuples even when supplied keys or values contain separators.
            foreach(var (key, value) in identity.OrderBy(fact => fact.Key, StringComparer.Ordinal)) {
                token.ThrowIfCancellationRequested();
                result.Append(key.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(key);
                result.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
            }
            return result.ToString();
        }
    }
}
