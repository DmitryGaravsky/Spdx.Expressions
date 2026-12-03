using System;
using System.Threading;
using Spdx.Expressions;

namespace Spdx.Compliance {
    public static partial class ComplianceEngine {
        /// <summary>Evaluates an original license field and analyzes its available routes for a new choice.</summary>
        /// <remarks>Uses the same admission, selection and policy rules as <see cref="Evaluate"/>.
        /// Only the supplied field and context participate. A compound assessment's conclusion, correction and
        /// document coverage remain on that assessment. To assess a historical conclusion, use <see cref="EvaluateConclusion"/>.</remarks>
        /// <exception cref="ArgumentNullException">The policy is null.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static ComplianceAlternativeAnalysis AnalyzeAlternatives(string? expression, CompliancePolicy policy,
            ComplianceContext? context = null, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(policy);
            cancellationToken.ThrowIfCancellationRequested();
            context ??= new();
            SpdxParsedExpression? syntax = null;
            bool profileConfigured = TryProfile(policy, context, out var prohibited);
            var evaluation = profileConfigured || !prohibited.IsEmpty
                ? EvaluateField(expression, policy, context, prohibited, false, cancellationToken, out syntax)
                : Result(policy, context, expression, UnconfiguredProfile(context));
            return new(evaluation, syntax, policy, context, profileConfigured, cancellationToken);
        }
        /// <summary>Evaluates an original parsed expression and analyzes its available routes without reparsing.</summary>
        /// <remarks>Uses the same admission, selection and policy rules as <see cref="EvaluateParsed"/>.
        /// Only the supplied expression and context participate. A compound assessment's conclusion, correction and
        /// document coverage remain on that assessment. To assess a historical conclusion, use <see cref="EvaluateConclusion"/>.</remarks>
        /// <exception cref="ArgumentNullException">The expression or policy is null.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static ComplianceAlternativeAnalysis AnalyzeParsedAlternatives(SpdxParsedExpression expression, CompliancePolicy policy,
            ComplianceContext? context = null, CancellationToken cancellationToken = default) {
            context ??= new();
            var evaluation = EvaluateParsedExpression(expression, policy, context, cancellationToken, out bool profileConfigured);
            return new(evaluation, expression, policy, context, profileConfigured, cancellationToken);
        }
    }
}
