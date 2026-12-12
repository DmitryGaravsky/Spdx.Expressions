using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class LicenseCauseEquality(CancellationToken token, EvidenceBudget budget) : IEqualityComparer<CycloneDxLicenseCause> {
        public bool Equals(CycloneDxLicenseCause? left, CycloneDxLicenseCause? right) {
            return ReferenceEquals(left, right) || left is not null && right is not null &&
                left.Pointer == right.Pointer && left.ProhibitedTerm == right.ProhibitedTerm &&
                SameFinding(left.Finding, right.Finding);
        }
        public int GetHashCode(CycloneDxLicenseCause cause) {
            var finding = cause.Finding;
            return HashCode.Combine(cause.Pointer, cause.ProhibitedTerm, finding.Decision, finding.Reason, finding.Span,
                finding.Kind, finding.SelectedIndex);
        }
        bool SameFinding(ComplianceFinding left, ComplianceFinding right) {
            token.ThrowIfCancellationRequested();
            if(ReferenceEquals(left, right))
                return true;
            budget.TakeWork();
            // Policy replay can rebuild the same finding with freshly allocated collections. Compare the evidence in source order.
            if(left.Decision != right.Decision || left.Reason != right.Reason || left.Kind != right.Kind ||
                !Nullable.Equals(left.Span, right.Span) || !Nullable.Equals(left.LicenseSpan, right.LicenseSpan) ||
                !Nullable.Equals(left.ExceptionSpan, right.ExceptionSpan) || left.Operand != right.Operand ||
                left.Selection != right.Selection || left.SelectedIndex != right.SelectedIndex ||
                left.CanonicalLicenseId != right.CanonicalLicenseId || left.IsDeprecated != right.IsDeprecated ||
                left.Reference != right.Reference || left.Notice != right.Notice || left.Ownership != right.Ownership ||
                left.AliasTarget != right.AliasTarget || left.TermAlias != right.TermAlias ||
                left.ProhibitedTerm != right.ProhibitedTerm || left.PendingCorrectionId != right.PendingCorrectionId ||
                !SameItems(left.Choices, right.Choices) || !SameItems(left.ConflictingObservations, right.ConflictingObservations) ||
                !SameNotices(left, right) || left.Diagnostics.Length != right.Diagnostics.Length ||
                left.Children.Length != right.Children.Length)
                return false;
            for(int index = 0; index < left.Diagnostics.Length; index++) {
                token.ThrowIfCancellationRequested();
                budget.TakeWork();
                if(!SameDiagnostic(left.Diagnostics[index], right.Diagnostics[index]))
                    return false;
            }
            for(int index = 0; index < left.Children.Length; index++) {
                if(!SameFinding(left.Children[index], right.Children[index]))
                    return false;
            }
            return true;
        }
        bool SameNotices(ComplianceFinding left, ComplianceFinding right) {
            return left.NoticeRequirements is { } requirements
                ? right.NoticeRequirements is { } other && SameItems(requirements, other)
                : right.NoticeRequirements is null;
        }
        bool SameItems<T>(ImmutableArray<T> left, ImmutableArray<T> right) {
            if(left == right)
                return true;
            if(left.Length != right.Length)
                return false;
            var comparer = EqualityComparer<T>.Default;
            for(int index = 0; index < left.Length; index++) {
                token.ThrowIfCancellationRequested();
                budget.TakeWork();
                if(!comparer.Equals(left[index], right[index]))
                    return false;
            }
            return true;
        }
        static bool SameDiagnostic(SpdxDiagnostic left, SpdxDiagnostic right) {
            if(left.Code != right.Code || left.Severity != right.Severity || !left.Span.Equals(right.Span))
                return false;
            return left.Limit is { } limit
                ? right.Limit is { } other && (limit.Kind, limit.Limit, limit.Observed, limit.Measurement) ==
                    (other.Kind, other.Limit, other.Observed, other.Measurement)
                : right.Limit is null;
        }
    }
}
