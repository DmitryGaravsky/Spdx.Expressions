using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    /// <summary>Evaluates license fields and parsed expressions against a loaded policy without performing I/O.</summary>
    public static partial class ComplianceEngine {
        /// <summary>Evaluates one original SPDX license field. Null represents a missing field.</summary>
        public static ComplianceEvaluation Evaluate(string? expression, CompliancePolicy policy, ComplianceContext? context = null,
            CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(policy);
            cancellationToken.ThrowIfCancellationRequested();
            context ??= new();
            if(!TryProfile(policy, context, out var prohibited) && prohibited.IsEmpty)
                return Result(policy, context, expression, UnconfiguredProfile(context));
            return EvaluateField(expression, policy, context, prohibited, false, cancellationToken);
        }
        /// <summary>Evaluates a successfully parsed SPDX expression under the same policy rules as <see cref="Evaluate"/>.</summary>
        /// <remarks>Uses the original source and syntax tree without parsing again. With a configured profile, the
        /// original parse measurements must satisfy the policy's input and native parser ceilings. If a ceiling
        /// is exceeded, the finding contains the native diagnostic with exact measurements. Its span can differ
        /// from the diagnostic for parsing the text under the same ceilings.</remarks>
        /// <exception cref="ArgumentNullException">The expression or policy is null.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static ComplianceEvaluation EvaluateParsed(SpdxParsedExpression expression, CompliancePolicy policy,
            ComplianceContext? context = null, CancellationToken cancellationToken = default) {
            return EvaluateParsedExpression(expression, policy, context, cancellationToken, out _);
        }
        static ComplianceEvaluation EvaluateParsedExpression(SpdxParsedExpression expression, CompliancePolicy policy,
            ComplianceContext? context, CancellationToken cancellationToken, out bool profileConfigured) {
            ArgumentNullException.ThrowIfNull(expression);
            ArgumentNullException.ThrowIfNull(policy);
            cancellationToken.ThrowIfCancellationRequested();
            context ??= new();
            profileConfigured = TryProfile(policy, context, out var prohibited);
            if(!profileConfigured && prohibited.IsEmpty)
                return Result(policy, context, expression.SourceText, UnconfiguredProfile(context));
            var failure = CheckParsedAdmission(expression, policy, cancellationToken);
            if(failure is not null)
                return ProjectFieldFailure(expression.SourceText, policy, context, failure, cancellationToken, complete: false);
            return EvaluateExpression(expression, policy, context, prohibited, cancellationToken);
        }
        internal static ComplianceFinding? CheckParsedAdmission(SpdxParsedExpression syntax, CompliancePolicy policy,
            CancellationToken token) {
            var diagnostic = SpdxExpressionParser.CheckLimits(syntax, policy.ParseOptions, token);
            return diagnostic is null ? null : new(Unknown, LimitExceeded) { Diagnostics = [diagnostic] };
        }
        internal static bool TryProfile(CompliancePolicy policy, ComplianceContext context, out PolicyPresence prohibited) {
            var profile = policy.Rules.GetProfile(context.Profile);
            prohibited = new(policy.Rules.GlobalProhibitions, profile?.Prohibitions ?? PolicyPresence.Empty.Local);
            return profile is not null;
        }
        internal static ComplianceEvaluation EvaluateField(string? text, CompliancePolicy policy, ComplianceContext context,
            PolicyPresence prohibited, bool idSlot, CancellationToken token) {
            return EvaluateField(text, policy, context, prohibited, idSlot, token, out _);
        }
        static ComplianceEvaluation EvaluateField(string? text, CompliancePolicy policy, ComplianceContext context,
            PolicyPresence prohibited, bool idSlot, CancellationToken token, out SpdxParsedExpression? syntax) {
            var field = SpdxLicenseFieldReader.Read(text, policy.ParseOptions, token);
            syntax = field.Expression;
            return EvaluateReadField(field, policy, context, prohibited, idSlot, token);
        }
        internal static ComplianceEvaluation EvaluateReadField(SpdxLicenseFieldResult field, CompliancePolicy policy,
            ComplianceContext context, PolicyPresence prohibited, bool idSlot, CancellationToken token, EvidenceBudget? budget = null) {
            var syntax = AdmittedFieldExpression(field, idSlot);
            if(syntax is not null)
                return EvaluateExpression(syntax, policy, context, prohibited, token, budget);
            if(field.Expression is null)
                return FieldFailure(field.SourceText, policy, context, field.Kind, [.. field.Diagnostics], idSlot, token);
            var invalid = new ComplianceFinding(Invalid, WrongField);
            return ProjectFieldFailure(field.SourceText, policy, context, invalid, token, complete: true);
        }
        internal static SpdxParsedExpression? AdmittedFieldExpression(SpdxLicenseFieldResult? field, bool idSlot) {
            var syntax = field?.Expression;
            return syntax is not null && (!idSlot || IsLicenseId(syntax)) ? syntax : null;
        }
        static bool IsLicenseId(SpdxParsedExpression syntax) {
            return syntax.Root is SpdxLicenseExpression { OrLater: false } &&
                SpdxLicenseRegistry.Default.TryGetLicense(syntax.SourceText, out _);
        }
        internal static ComplianceEvaluation FieldFailure(string? text, CompliancePolicy policy, ComplianceContext context,
            SpdxLicenseFieldKind kind, ImmutableArray<SpdxDiagnostic> diagnostics, bool idSlot, CancellationToken token) {
            var finding = kind switch {
                SpdxLicenseFieldKind.Missing => new ComplianceFinding(Unknown, FieldMissing),
                SpdxLicenseFieldKind.Empty => new(Invalid, FieldEmpty),
                SpdxLicenseFieldKind.LimitExceeded => new(Unknown, LimitExceeded),
                SpdxLicenseFieldKind.None when !idSlot => new(Review, FieldNone),
                SpdxLicenseFieldKind.NoAssertion when !idSlot => new(Unknown, FieldNoassertion),
                SpdxLicenseFieldKind.InvalidSyntax => new(Invalid, InvalidSyntax),
                _ => new(Invalid, WrongField)
            };
            return ProjectFieldFailure(text, policy, context, finding with { Diagnostics = diagnostics }, token,
                complete: kind != SpdxLicenseFieldKind.LimitExceeded);
        }
        internal static ComplianceEvaluation ProjectFieldFailure(string? text, CompliancePolicy policy, ComplianceContext context,
            ComplianceFinding finding, CancellationToken token, bool complete) {
            if(RejectFieldSelection(context, text, finding, complete, token))
                finding = RejectSelection(finding, context.SelectedBranch);
            return Result(policy, context, text, finding, complete);
        }
        static bool RejectFieldSelection(ComplianceContext context, string? text, ComplianceFinding finding, bool complete,
            CancellationToken token) {
            if(context.OrSelections is { } batch)
                return complete || context.SelectedBranch is not null || SelectionBinding.HasKnownMismatch(batch, text, token);
            return complete && context.SelectedBranch is not null && finding.Decision != Invalid;
        }
        static ComplianceEvaluation EvaluateExpression(SpdxParsedExpression syntax, CompliancePolicy policy, ComplianceContext context,
            PolicyPresence prohibited, CancellationToken token, EvidenceBudget? budget = null) {
            var profile = policy.Rules.GetProfile(context.Profile);
            var finding = profile is null ? UnconfiguredProfile(context) :
                new ExpressionEvaluation(policy, profile, context, syntax, token, budget).Run();
            var explanation = ExpressionEvaluation.ApplyPresence(syntax, policy, prohibited, token, finding, context.SelectedBranch);
            return Result(policy, context, syntax.SourceText, explanation);
        }
        internal static ComplianceEvaluation EvaluateBoundExpression(SpdxParsedExpression syntax, CompliancePolicy policy,
            PolicyProfile profile, ComplianceContext context, Dictionary<(int Start, int Length), int>? bound, CancellationToken token,
            EvidenceBudget? budget = null) {
            var evaluator = new ExpressionEvaluation(policy, profile, context, syntax, token, budget);
            var finding = evaluator.RunBound(bound);
            return Result(policy, context, syntax.SourceText, finding);
        }
        internal static ComplianceFinding UnconfiguredProfile(ComplianceContext context) {
            var finding = new ComplianceFinding(Review, ProfileUnconfigured);
            if(context.OrSelections is not null && context.SelectedBranch is not null)
                return RejectSelection(finding, context.SelectedBranch);
            return finding;
        }
        internal static ComplianceFinding RejectSelection(ComplianceFinding finding, string? legacyText) {
            return new(Invalid, SelectionMismatch) { Selection = legacyText, Children = [finding] };
        }
        internal static ComplianceEvaluation Result(CompliancePolicy policy, ComplianceContext context, string? text,
            ComplianceFinding finding, bool complete = true) {
            string? effective = policy.Identity.SchemaVersion == CompliancePolicy.ExtendedSchema &&
                policy.Rules.GetProfile(context.Profile) is not null ? context.Profile : null;
            var evaluation = new ComplianceEvaluation(policy.Identity, context.Profile, text, finding, complete);
            return evaluation.WithProjection(finding, effective);
        }
        internal static ComplianceFinding EvaluateTerm(PolicyProfile profile, ComplianceContext context,
            TermRewrite rewrite, CancellationToken token, EvidenceBudget? budget = null, SpdxSourceSpan? span = null) {
            budget?.TakeWork(span: span);
            var term = rewrite.Original;
            if(rewrite.RuleTarget is null)
                return EvaluateExact(profile, context.Delivery, term, token, budget, span);
            ComplianceFinding finding;
            if(profile.TryDecision(term, out var decision) && decision == Deny)
                finding = new(Deny, term.Exception is null ? ListedDeny : PairDenied);
            else if(rewrite.Effective is { } effective)
                finding = EvaluateExact(profile, context.Delivery, effective, token, budget, span);
            else
                finding = new(Review, AliasExceptionConflict);
            if(term.Exception is null) {
                SpdxLicenseRegistry.Default.TryGetLicense(term.BaseId, out var entry);
                finding = finding with { CanonicalLicenseId = entry!.Identifier, IsDeprecated = entry.IsDeprecated };
            }
            try {
                return finding with { TermAlias = rewrite.Evidence(budget, span) };
            }
            catch(EvidenceLimitException error)
                when(finding.Decision == Deny) {
                error.CompletedFinding = finding with { Span = span };
                throw;
            }
        }
        static ComplianceFinding EvaluateExact(PolicyProfile profile, NoticeDelivery? delivery, PolicyTerm term, CancellationToken token,
            EvidenceBudget? budget, SpdxSourceSpan? span) {
            SpdxLicenseRegistry.Default.TryGetLicense(term.BaseId, out var entry);
            var required = profile.Notices.Evaluate(term, delivery, token, budget, span);
            if(term.Exception is { } exception)
                return required ?? EvaluatePair(profile, term, entry!.IsDeprecated, exception);
            string id = term.License;
            bool listed = profile.TryDecision(term, out var decision);
            ComplianceFinding finding;
            if(required is not null)
                finding = required;
            else if(listed && decision == Deny)
                finding = new(Deny, ListedDeny);
            else if(id.EndsWith('+'))
                finding = listed ? new(Allow, ListedAllow) : new(Review, OrLaterUnlisted);
            else if(entry!.IsDeprecated)
                finding = new(Review, DeprecatedId);
            else if(listed)
                finding = new(Allow, ListedAllow);
            else if(profile.LegacyNotice is { } notice && notice.License == id) {
                budget?.TakeWork(span: span);
                finding = CheckNotice(notice, delivery);
            }
            else
                finding = new(Review, NoPolicyRule);
            return finding with { CanonicalLicenseId = entry!.Identifier, IsDeprecated = entry.IsDeprecated };
        }
        static ComplianceFinding EvaluatePair(PolicyProfile profile, PolicyTerm term, bool deprecatedLicense, string exception) {
            if(!SpdxLicenseRegistry.Default.TryGetException(exception, out var entry) ||
                !profile.TryDecision(term, out var decision))
                return new(Review, PairUnlisted);
            if(decision == Deny)
                return new(Deny, PairDenied);
            if(deprecatedLicense || entry.IsDeprecated)
                return new(Review, DeprecatedId);
            return new(Allow, PairAllowed);
        }
        static ComplianceFinding CheckNotice(NoticeRule rule, NoticeDelivery? delivery) {
            var (evidence, status) = PolicyNotices.Check(rule.File, rule.Sha256, delivery);
            return new(PolicyNotices.Decision(status), status) { Notice = evidence };
        }
    }
    sealed class ExpressionEvaluation(CompliancePolicy policy, PolicyProfile profile, ComplianceContext context, SpdxParsedExpression syntax,
        CancellationToken token, EvidenceBudget? budget = null) {
        readonly Dictionary<SpdxReferenceExpression, SpdxReferenceResolution> resolutions = new();
        Dictionary<(int Start, int Length), int>? selections;
        internal ComplianceFinding Run() {
            ResolveReferences();
            var root = syntax.Root;
            while(root is SpdxGroupExpression group) {
                token.ThrowIfCancellationRequested();
                budget?.TakeWork(span: group.Span);
                root = group.Inner;
            }
            SpdxOrExpression? legacyOuter = null;
            bool rejected;
            if(context.OrSelections is { } batch) {
                if(context.SelectedBranch is null)
                    selections = SelectionBinding.Bind(batch, syntax.SourceText, syntax, unavailable: false, token, budget).Entries;
                rejected = selections is null;
            }
            else {
                legacyOuter = root as SpdxOrExpression;
                rejected = context.SelectedBranch is not null && legacyOuter is null;
            }
            var finding = Visit(syntax.Root, legacyOuter);
            if(rejected)
                finding = ComplianceEngine.RejectSelection(finding, context.SelectedBranch);
            token.ThrowIfCancellationRequested();
            return finding;
        }
        internal static ComplianceFinding ApplyPresence(SpdxParsedExpression syntax, CompliancePolicy policy, PolicyPresence prohibited,
            CancellationToken token, ComplianceFinding finding, string? selection) {
            foreach(var (presence, _) in FindPresence(syntax, policy, prohibited, token))
                return presence with { Children = [finding], Selection = selection };
            token.ThrowIfCancellationRequested();
            return finding;
        }
        internal ComplianceFinding RunBound(Dictionary<(int Start, int Length), int>? bound) {
            ResolveReferences();
            selections = bound;
            var finding = Visit(syntax.Root);
            token.ThrowIfCancellationRequested();
            return finding;
        }
        void ResolveReferences() {
            if(context.References is not { } references)
                return;
            foreach(var resolution in references.Resolve(syntax, context.Document, token, budget)) {
                token.ThrowIfCancellationRequested();
                resolutions.Add(resolution.Occurrence, resolution);
            }
        }
        internal static IEnumerable<(ComplianceFinding Finding, string Term)> FindPresence(SpdxParsedExpression syntax,
            CompliancePolicy policy, PolicyPresence prohibited, CancellationToken token) {
            foreach(var (finding, term, _, original) in FindPresenceFacts(syntax, policy, prohibited, token))
                yield return (WithOperand(finding, syntax.SourceText, original.Span, original.Kind, token), term);
        }
        internal static IEnumerable<(ComplianceFinding Finding, string Term, TermRewrite Rewrite, SpdxExpressionNode Original)> FindPresenceFacts(
            SpdxParsedExpression syntax, CompliancePolicy policy, PolicyPresence prohibited, CancellationToken token, EvidenceBudget? budget = null) {
            if(prohibited.IsEmpty)
                yield break;
            SpdxLicenseExpression? paired = null;
            foreach(var node in syntax.Root.EnumerateNodes(token)) {
                budget?.TakeWork(span: node.Span);
                if(node == paired)
                    continue;
                SpdxExpressionNode originalLeft = node;
                if(node is SpdxWithExpression { Operand: SpdxLicenseExpression left }) {
                    // This visit includes left-operand bans. The next pre-order visit would count them again.
                    originalLeft = paired = left;
                }
                else if(node is not SpdxLicenseExpression)
                    continue;
                if(policy.Rules.Terms.RewriteAtom(node) is not { } rewrite)
                    continue;
                foreach(var (match, key, onOriginalLeft) in prohibited.Find(rewrite, token, budget, node.Span)) {
                    var finding = match;
                    if(node is SpdxWithExpression with && !onOriginalLeft)
                        finding = finding with { LicenseSpan = with.Operand.Span, ExceptionSpan = with.ExceptionSpan };
                    var source = onOriginalLeft ? originalLeft : node;
                    yield return (finding, key, rewrite, source);
                }
            }
        }
        ComplianceFinding Visit(SpdxExpressionNode node, SpdxOrExpression? outer = null) {
            token.ThrowIfCancellationRequested();
            budget?.TakeWork(span: node.Span);
            var finding = node switch {
                SpdxLicenseExpression license => policy.Rules.Terms.RewriteAtom(license) is { } rewrite
                    ? ComplianceEngine.EvaluateTerm(profile, context, rewrite, token, budget, node.Span) : new(Review, UnknownId),
                SpdxReferenceExpression reference => Reference(reference),
                SpdxWithExpression pair => Pair(pair),
                SpdxGroupExpression group => Group(group, outer),
                SpdxAndExpression and => All(Children(and.Operands, and)),
                SpdxOrExpression or => VisitOr(or, outer),
                _ => throw new InvalidOperationException()
            };
            try {
                return WithOperand(finding, syntax.SourceText, node.Span, node.Kind, token, budget);
            }
            catch(EvidenceLimitException error)
                when(finding.Decision is Deny or Invalid) {
                error.CompletedFinding = finding with { Span = node.Span, Kind = node.Kind };
                throw;
            }
        }
        internal static ComplianceFinding WithOperand(ComplianceFinding finding, string source, SpdxSourceSpan span,
            SpdxExpressionKind kind, CancellationToken token, EvidenceBudget? budget = null) {
            token.ThrowIfCancellationRequested();
            budget?.TakeProjectedCharacters(span.Length, span);
            string operand = source.Substring(span.Start, span.Length);
            return finding with { Operand = operand, Span = span, Kind = kind };
        }
        ComplianceFinding Group(SpdxGroupExpression group, SpdxOrExpression? outer) {
            try {
                var inner = Visit(group.Inner, outer);
                return new(inner.Decision, inner.Reason) { Children = [inner] };
            }
            catch(EvidenceLimitException error)
                when(error.CompletedFinding is not null) {
                var inner = error.CompletedFinding;
                error.CompletedFinding = new(inner.Decision, inner.Reason) {
                    Span = group.Span,
                    Kind = group.Kind,
                    Children = [inner]
                };
                throw;
            }
        }
        ImmutableArray<ComplianceFinding> Children(IReadOnlyList<SpdxExpressionNode> operands, SpdxAndExpression? required = null) {
            token.ThrowIfCancellationRequested();
            budget?.TakeWork(operands.Count);
            var children = ImmutableArray.CreateBuilder<ComplianceFinding>(operands.Count);
            ComplianceFinding? mandatory = null;
            try {
                foreach(var operand in operands) {
                    var child = Visit(operand);
                    children.Add(child);
                    if(required is not null && child.Decision is Deny or Invalid)
                        mandatory = StrongerFailure(mandatory, child);
                }
            }
            catch(EvidenceLimitException error) {
                // A failed mandatory operand is established even if later operands were too expensive to visit.
                // An unfinished disjunction may still have a viable route.
                var known = StrongerFailure(mandatory, error.CompletedFinding);
                error.CompletedFinding = required is not null && known is not null
                    ? new(known.Decision, known.Decision == Deny ? AndDenied : AndInvalid) {
                        Span = required.Span,
                        Kind = required.Kind,
                        Children = [known]
                    } : null;
                throw;
            }
            return children.MoveToImmutable();
        }
        static ComplianceFinding? StrongerFailure(ComplianceFinding? previous, ComplianceFinding? current) {
            return previous?.Decision == Deny ? previous : current?.Decision == Deny ? current : previous ?? current;
        }
        ComplianceFinding Pair(SpdxWithExpression pair) {
            var result = new ComplianceFinding(Review, PairUnlisted);
            if(policy.Rules.Terms.RewriteAtom(pair) is { } rewrite)
                result = ComplianceEngine.EvaluateTerm(profile, context, rewrite, token, budget, pair.Span);
            if(pair.Operand is SpdxReferenceExpression reference)
                result = result with { Children = [Visit(reference)] };
            return result with { LicenseSpan = pair.Operand.Span, ExceptionSpan = pair.ExceptionSpan };
        }
        ComplianceFinding Reference(SpdxReferenceExpression node) {
            resolutions.TryGetValue(node, out var match);
            var definition = match?.Definition;
            const string prefix = "LicenseRef-";
            budget?.TakeProjectedCharacters(prefix.Length + node.LicenseId.Length, node.Span);
            string id = prefix + node.LicenseId;
            string? digest = definition is null ? null : context.References!.GetDigest(definition);
            bool approved = digest is not null && policy.Rules.Approves(definition!.DocumentIdentity, id, digest);
            var reason = match?.Status switch {
                SpdxReferenceResolutionStatus.Resolved => approved ? ReferenceApproved : ReferenceUnapproved,
                SpdxReferenceResolutionStatus.UnknownDocumentAlias => AliasUnknown,
                SpdxReferenceResolutionStatus.DefinitionMissing => DefinitionMissing,
                _ => ReferenceUnresolved
            };
            return new(approved ? Allow : Review, reason) {
                Reference = new(context.Document, match?.TargetDocumentIdentity, id, match?.Status, digest, approved)
            };
        }
        static ComplianceFinding All(ImmutableArray<ComplianceFinding> children) {
            var strongest = Allow;
            foreach(var child in children) {
                if(AndRank(child.Decision) > AndRank(strongest))
                    strongest = child.Decision;
            }
            var result = strongest switch {
                Deny => new ComplianceFinding(Deny, AndDenied),
                Invalid => new(Invalid, AndInvalid),
                Review or Unknown => new(Review, AndUnresolved),
                Conditional => new(Conditional, AndConditional),
                _ => new(Allow, AndAllAllowed)
            };
            return result with { Children = children };
        }
        static int AndRank(ComplianceDecision decision) {
            return decision switch {
                Deny => 5,
                Invalid => 4,
                Review or Unknown => 3,
                Conditional => 2,
                _ => 1
            };
        }
        ComplianceFinding VisitOr(SpdxOrExpression node, SpdxOrExpression? legacyOuter) {
            var children = Children(node.Operands);
            if(selections is not null && selections.TryGetValue((node.Span.Start, node.Span.Length), out int index))
                return Selected(children, index);
            if(node == legacyOuter && context.SelectedBranch is { } legacyText)
                return SelectByText(children, legacyText);
            return Any(children);
        }
        ComplianceFinding Any(ImmutableArray<ComplianceFinding> children) {
            token.ThrowIfCancellationRequested();
            var choices = ImmutableArray.CreateBuilder<string>();
            bool allDenied = true;
            foreach(var child in children) {
                token.ThrowIfCancellationRequested();
                allDenied &= child.Decision == Deny;
                if(child.Decision is Allow or Conditional) {
                    budget?.TakeWork(span: child.Span);
                    choices.Add(child.Operand!);
                }
            }
            var result = choices.Count > 0 ? new ComplianceFinding(Conditional, ChoiceRequired) { Choices = choices.ToImmutable() }
                : allDenied ? new(Deny, OrAllDenied) : new(Review, OrUnresolved);
            return result with { Children = children };
        }
        ComplianceFinding SelectByText(ImmutableArray<ComplianceFinding> children, string selection) {
            var result = new ComplianceFinding(Invalid, SelectionMismatch) { Selection = selection, Children = children };
            int? index = null;
            for(int i = 0; i < children.Length; i++) {
                token.ThrowIfCancellationRequested();
                budget?.TakeWork();
                if(children[i].Operand != selection)
                    continue;
                if(index is not null)
                    return result;
                index = i;
            }
            return index is int selected ? Selected(children, selected) : result;
        }
        static ComplianceFinding Selected(ImmutableArray<ComplianceFinding> children, int index) {
            var child = children[index];
            var reason = child.Decision switch {
                Allow => ChoiceAllowed,
                Deny => ChoiceDenied,
                _ => child.Reason
            };
            return new(child.Decision, reason) { Selection = child.Operand, SelectedIndex = index, Children = children };
        }
    }
}
