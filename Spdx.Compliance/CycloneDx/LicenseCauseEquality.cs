using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    sealed class LicenseCauseEquality(CancellationToken token) : IEqualityComparer<CycloneDxLicenseCause> {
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
            // Policy replay can rebuild the same finding with freshly allocated collections. Compare the evidence in source order.
            if(left.Decision != right.Decision || left.Reason != right.Reason || left.Kind != right.Kind ||
                !Nullable.Equals(left.Span, right.Span) || !Nullable.Equals(left.LicenseSpan, right.LicenseSpan) ||
                !Nullable.Equals(left.ExceptionSpan, right.ExceptionSpan) || left.Operand != right.Operand ||
                left.Selection != right.Selection || left.SelectedIndex != right.SelectedIndex ||
                left.CanonicalLicenseId != right.CanonicalLicenseId || left.IsDeprecated != right.IsDeprecated ||
                left.Reference != right.Reference || left.Notice != right.Notice || left.Ownership != right.Ownership ||
                left.AliasTarget != right.AliasTarget || left.TermAlias != right.TermAlias ||
                left.ProhibitedTerm != right.ProhibitedTerm || left.PendingCorrectionId != right.PendingCorrectionId ||
                !left.Choices.SequenceEqual(right.Choices) || !left.ConflictingObservations.SequenceEqual(right.ConflictingObservations) ||
                !SameNotices(left, right) || left.Diagnostics.Length != right.Diagnostics.Length ||
                left.Children.Length != right.Children.Length)
                return false;
            for(int index = 0; index < left.Diagnostics.Length; index++) {
                if(!SameDiagnostic(left.Diagnostics[index], right.Diagnostics[index]))
                    return false;
            }
            for(int index = 0; index < left.Children.Length; index++) {
                if(!SameFinding(left.Children[index], right.Children[index]))
                    return false;
            }
            return true;
        }
        static bool SameNotices(ComplianceFinding left, ComplianceFinding right) {
            return left.NoticeRequirements is { } requirements
                ? right.NoticeRequirements is { } other && requirements.SequenceEqual(other)
                : right.NoticeRequirements is null;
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
