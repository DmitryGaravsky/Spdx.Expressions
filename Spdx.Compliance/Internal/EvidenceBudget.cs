using System;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class EvidenceBudget(ComplianceLimits limits) {
        long entries;
        long inputCharacters;
        long work;
        long projectedCharacters;
        internal bool AllInputCharactersUsed => inputCharacters == limits.MaxLicenseEvidenceCharacters;
        internal void CheckNextEntry() {
            Check(LicenseEvidenceLimitKind.Entries, limits.MaxLicenseEvidenceEntries, entries + 1, null);
        }
        internal LicenseEvidenceLimitExceeded? TryTakeEntry() {
            long next = entries + 1;
            if(next > limits.MaxLicenseEvidenceEntries)
                return new(LicenseEvidenceLimitKind.Entries, limits.MaxLicenseEvidenceEntries, next, null);
            entries = next;
            return null;
        }
        internal void Admit(LicenseEvidence evidence) {
            CheckNextEntry();
            long count = (long)evidence.Key.Length + (evidence.Text?.Length ?? 0) + (evidence.Location?.Length ?? 0) +
                (evidence.OriginKey?.Length ?? 0) + (evidence.ContentSha256?.Length ?? 0) + (evidence.Document?.Length ?? 0);
            TakeInputCharacters(count);
            entries++;
        }
        internal void Admit(ConclusionSelection selection) {
            TakeInputCharacters((long)selection.SourceKey.Length + selection.Selections.SourceText.Length);
        }
        internal void TakeWork(long count = 1, SpdxSourceSpan? span = null) {
            long next = work + count;
            Check(LicenseEvidenceLimitKind.EvaluationWork, limits.MaxLicenseEvidenceWork, next, span);
            work = next;
        }
        internal void TakeProjectedCharacters(int count, SpdxSourceSpan? span) {
            long next = projectedCharacters + count;
            Check(LicenseEvidenceLimitKind.ProjectedCharacters, limits.MaxLicenseEvidenceProjectedCharacters, next, span);
            projectedCharacters = next;
        }
        void TakeInputCharacters(long count) {
            if(TryTakeInputCharacters(count) is { } limit)
                throw new EvidenceLimitException(limit);
        }
        internal LicenseEvidenceLimitExceeded? TryTakeInputCharacters(long count) {
            long next = inputCharacters + count;
            if(next > limits.MaxLicenseEvidenceCharacters)
                return new(LicenseEvidenceLimitKind.InputCharacters, limits.MaxLicenseEvidenceCharacters, next, null);
            inputCharacters = next;
            return null;
        }
        static void Check(LicenseEvidenceLimitKind kind, int limit, long observed, SpdxSourceSpan? span) {
            if(observed > limit)
                throw new EvidenceLimitException(new(kind, limit, observed, span));
        }
    }
    sealed class EvidenceLimitException(LicenseEvidenceLimitExceeded limit) : Exception {
        internal LicenseEvidenceLimitExceeded Limit { get; } = limit;
        internal string? SourceKey { get; set; }
        internal ComplianceFinding? CompletedFinding { get; set; }
    }
}
