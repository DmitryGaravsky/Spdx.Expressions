using System;
using System.Collections.Generic;
using System.Threading;

namespace Spdx.Compliance {
    public static partial class ComplianceEngine {
        /// <summary>Evaluates a primary license declaration, optional designated conclusion, and additional evidence under one policy.</summary>
        /// <remarks>Each source supplies its own reference scope. Additional evidence can block or qualify the decision,
        /// but cannot select an alternative or grant distribution permission. Additional evidence is enumerated once,
        /// subject to the supplied cumulative limits. A limit can yield a partial result with previously established findings.
        /// Cancellation and exceptions from the evidence enumerator propagate to the caller.
        /// Required fields are checked even if the requested policy profile is absent.</remarks>
        /// <param name="primary">The primary occurrence. Use an expression with null text to represent an absent field.</param>
        /// <param name="policy">The distribution policy to apply.</param>
        /// <param name="additionalEvidence">Other significant evidence, or null when none was supplied.</param>
        /// <param name="options">The designated conclusion, any source-bound selection, and caller completeness assertions.</param>
        /// <param name="context">Policy profile, reference evidence and delivery inventory. Specify document scopes on the evidence
        /// and set choices through <paramref name="options"/>.</param>
        /// <param name="limits">Inclusive cumulative limits, or null to use the defaults.</param>
        /// <param name="cancellationToken">A token that cancels processing.</param>
        /// <exception cref="ArgumentNullException">The primary evidence, policy, or an enumerated evidence occurrence is null.</exception>
        /// <exception cref="ArgumentException">Admitted source keys are duplicated, the primary role or applicability conflicts
        /// with its position, or the context specifies a document scope or choice.</exception>
        /// <exception cref="ArgumentOutOfRangeException">A cumulative limit is outside the supported range.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static LicenseEvidenceEvaluation EvaluateEvidence(LicenseEvidence primary, CompliancePolicy policy,
            IEnumerable<LicenseEvidence>? additionalEvidence = null, LicenseEvidenceOptions? options = null,
            ComplianceContext? context = null, ComplianceLimits? limits = null, CancellationToken cancellationToken = default) {
            context ??= new();
            var analysis = EvidenceProcessing.Evaluate(primary, policy, additionalEvidence, options, context, limits, cancellationToken);
            return EvidenceDecision.Project(analysis, policy, context, cancellationToken);
        }
    }
}
