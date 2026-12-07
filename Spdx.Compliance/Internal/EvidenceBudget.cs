using System;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class EvidenceBudget(ComplianceLimits limits) {
        long entries;
        long inputCharacters;
        long work;
        long projectedCharacters;
        internal void CheckNextEntry() {
            Check(LicenseEvidenceLimitKind.Entries, limits.MaxLicenseEvidenceEntries, entries + 1, null);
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
        internal void TakeWork(int count = 1, SpdxSourceSpan? span = null) {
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
            long next = inputCharacters + count;
            Check(LicenseEvidenceLimitKind.InputCharacters, limits.MaxLicenseEvidenceCharacters, next, null);
            inputCharacters = next;
        }
        static void Check(LicenseEvidenceLimitKind kind, int limit, long observed, SpdxSourceSpan? span) {
            if(observed > limit)
                throw new EvidenceLimitException(new(kind, limit, observed, span));
        }
    }
    sealed class EvidenceLimitException(LicenseEvidenceLimitExceeded limit) : Exception {
        internal LicenseEvidenceLimitExceeded Limit { get; } = limit;
        internal string? SourceKey { get; set; }
    }
}
