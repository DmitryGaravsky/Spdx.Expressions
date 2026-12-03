using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    static partial class ComponentLicenses {
        internal sealed partial class EvidenceEvaluation {
            ImmutableArray<CycloneDxLicenseCause>.Builder? causes;
            HashSet<CycloneDxLicenseCause>? recorded;
            internal ComponentCompliance Run(JsonElement component, ImmutableArray<CycloneDxComponentEvidence>.Builder? details,
                CycloneDxOccurrenceOptions? options) {
                if(details is not null) {
                    causes = ImmutableArray.CreateBuilder<CycloneDxLicenseCause>();
                    recorded = new(new LicenseCauseEquality(token));
                }
                var declaration = Clone(component.Get("licenses"));
                var evidence = component.Get("evidence");
                var observations = Clone(evidence.Get("licenses"));
                string declarationPointer = occurrence.Pointer + "/licenses";
                string evidencePointer = occurrence.Pointer + "/evidence";
                Collect(declaration, declarationPointer, CycloneDxLicenseRole.Primary);
                if(evidence.ValueKind is JsonValueKind.Undefined or JsonValueKind.Object)
                    Collect(observations, evidencePointer + "/licenses", CycloneDxLicenseRole.Observation);
                else {
                    var malformed = Clone(evidence);
                    AddSource(evidencePointer, CycloneDxLicenseRole.Observation, CycloneDxLicenseForm.Collection,
                        malformed, malformed, new(WrongField, Invalid));
                }
                bool singlePrimary = declaration.ValueKind == JsonValueKind.Array && declaration.GetArrayLength() == 1;
                ProjectedSource? primary = null;
                ProjectedSource? observed = null;
                int substantive = 0;
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    if(source.Role == CycloneDxLicenseRole.Primary) {
                        if(singlePrimary && source.ValidShape)
                            primary = source;
                    }
                    else if(IsSubstantive(source)) {
                        substantive++;
                        observed = source;
                    }
                    if(source.Evaluation is { } fieldEvaluation && (source.Malformed || !fieldEvaluation.IsComplete))
                        Record(DecisionFact.From(source.Pointer, fieldEvaluation));
                }
                var term = primary?.Term ?? ReadDeclaration(declaration);
                string primaryPointer = primary?.Pointer ?? declarationPointer;
                bool primaryConcluded = HasRole(primary, "concluded");
                bool paired = interpretation.Mode != CycloneDxConclusionMode.Legacy && unvisitedObservationEntries is null &&
                    substantive == 1 && primaryConcluded && HasRole(observed, "declared");
                bool applicable = paired && CanAssessPair(primary!) && CanAssessPair(observed!);
                bool hasContextChoice = context.OrSelections is not null || context.SelectedBranch is not null;
                bool mixed = requested is not null && hasContextChoice ||
                    context.OrSelections is not null && context.SelectedBranch is not null;
                var comparison = applicable && exhausted is null ? Compare(primary!, observed!, hasContextChoice) : null;
                var correction = ReadCorrection(component, policy, token, out var claim, options);
                var correctionFailure = CorrectionFailure(occurrence, correction);
                var target = paired ? observed : primary;
                var binding = comparison is null && !mixed
                    ? BindProjectedSelection(primary, observed, primaryPointer, substantive, paired, out target) : default;
                var primaryBinding = !paired ? binding : default;
                if(!mixed && context.OrSelections is { } batch) {
                    var selection = new ConclusionSelection(primaryPointer, batch);
                    primaryBinding = ComplianceEngine.BindSelection(selection, primaryPointer, term.Text, primary?.Comparable,
                        primary?.Unavailable == true, token);
                }
                var primaryContext = mixed || context.OrSelections is not null ? unselected : context;
                var primaryEvaluation = comparison is not null && !hasContextChoice
                    ? WithoutPresence(comparison.ConcludedEvaluation) : EvaluatePrimary(term, primary, primaryContext, primaryBinding.Entries);
                var primaryFact = DecisionFact.From(primaryPointer, primaryEvaluation);
                var rejection = ReadRejection(primaryFact, primary, requested is null ? primary : target,
                    binding.Rejected || primaryBinding.Rejected || mixed);
                if(primaryEvaluation.Finding.Reason == SelectionMismatch) {
                    primaryEvaluation = EvaluatePrimary(term, primary, unselected, null);
                    primaryFact = DecisionFact.From(primaryPointer, primaryEvaluation);
                }
                var inputs = comparison?.Inputs ?? new DecisionInputs(primaryFact);
                if(comparison is null || hasContextChoice) {
                    var related = comparison is not null ? comparison.Inputs.Primary :
                        applicable && observed?.Comparable is not null
                            ? DecisionFact.From(observed.Pointer, EvaluateSource(observed.Term, observed.Field, unselected)) : null;
                    inputs = inputs with { Primary = primaryFact, Related = related, UseRelatedOutcome = false };
                    if(related is not null && comparison is null)
                        Record(related);
                }
                if(comparison is not null) {
                    foreach(var cause in comparison.Causes) {
                        token.ThrowIfCancellationRequested();
                        Record(DecisionFact.From(cause.Source.Key, cause.Finding, cause.Source.Expression.SourceText, cause.ProhibitedTerm));
                    }
                }
                Record(primaryFact);
                if(rejection is not null)
                    Record(rejection);
                if(exhausted is not null)
                    Record(exhausted);
                if(firstSkipped is not null && firstSkipped != exhausted?.Key)
                    Record(new(firstSkipped, new(Unknown, LimitExceeded)));
                var conflict = comparison is null ? applicable ? null : FindConflicts(primary, substantive)
                    : PairConflict(comparison, observed!, hasContextChoice);
                var presence = FindPresence(primary, applicable ? observed : null, comparison is not null);
                inputs = inputs with {
                    Presence = inputs.Presence ?? presence,
                    Rejection = rejection ?? inputs.Rejection,
                    Exhaustion = exhausted,
                    Conflict = conflict,
                    CorrectionFailure = correctionFailure,
                    PendingCorrection = PendingCorrection(primaryFact, term, occurrence, policy, correction, claim)
                };
                var resolution = DecisionResolution.Resolve(inputs);
                var evaluation = resolution.Project(primaryEvaluation);
                if(correctionFailure is not null)
                    Record(resolution.Effective.Finding.Reason == CorrectionMismatch ? resolution.Effective : correctionFailure);
                var effectiveCause = new CycloneDxLicenseCause(resolution.Effective.Key, evaluation.Finding, resolution.Effective.ProhibitedTerm);
                Publish(details, comparison, effectiveCause, evaluation.ActionSourceKey);
                token.ThrowIfCancellationRequested();
                return new(occurrence, declaration, observations, evaluation, correction);
            }
            ConclusionEvaluation? Compare(ProjectedSource primary, ProjectedSource observed, bool hasContextChoice) {
                if(primary.Comparable is not { } conclusion || observed.Comparable is not { } original)
                    return null;
                string? scope = string.IsNullOrWhiteSpace(unselected.Document) ? null : unselected.Document;
                var declaredSource = new ComplianceExpressionSource(observed.Pointer, original, scope);
                var concludedSource = new ComplianceExpressionSource(primary.Pointer, conclusion, scope);
                var trust = interpretation.Mode == CycloneDxConclusionMode.AcceptUniqueSelection && !hasContextChoice
                    ? ConclusionTrustMode.AcceptUniqueSelection : ConclusionTrustMode.Audit;
                return ComplianceEngine.EvaluateConclusionCore(declaredSource, concludedSource, policy, unselected,
                    trust, hasContextChoice ? null : requested, token);
            }
            static bool HasRole(ProjectedSource? source, string acknowledgement) {
                return source is { IsExpressionSlot: true, ValidShape: true, EligibleAcknowledgementPlacement: true } &&
                    source.Acknowledgement == acknowledgement;
            }
            static bool CanAssessPair(ProjectedSource source) {
                return source.Unavailable || source.Comparable is not null;
            }
            SelectionBinding BindProjectedSelection(ProjectedSource? primary, ProjectedSource? observed, string primaryPointer,
                int substantive, bool paired, out ProjectedSource? target) {
                target = paired ? observed : primary;
                if(requested is null)
                    return default;
                bool knownCandidate = substantive == 1 && HasRole(observed, "declared");
                bool roleUnavailable = unvisitedObservationEntries.HasValue &&
                    interpretation.Mode != CycloneDxConclusionMode.Legacy && HasRole(primary, "concluded") &&
                    (substantive == 0 || knownCandidate);
                if(roleUnavailable && knownCandidate && requested.SourceKey == observed!.Pointer)
                    target = observed;
                else if(roleUnavailable && substantive == 0 && IsUnvisitedObservationKey(requested.SourceKey))
                    return new(null, SelectionBindingStatus.Unavailable);
                string expectedKey = target?.Pointer ?? primaryPointer;
                var binding = ComplianceEngine.BindSelection(requested, expectedKey, target?.Term.Text, target?.Comparable,
                    target?.Unavailable == true, token);
                // A checked batch remains conditional until the source's role is known.
                return roleUnavailable && !binding.Rejected ? new(null, SelectionBindingStatus.Unavailable) : binding;
            }
            DecisionFact? ReadRejection(DecisionFact primaryFact, ProjectedSource? primary, ProjectedSource? target, bool rejected) {
                if(primaryFact.Finding.Reason == SelectionMismatch)
                    return primaryFact;
                if(!rejected)
                    return null;
                var independent = target is not null && target != primary
                    ? DecisionFact.From(target.Pointer, EvaluatePrimary(target.Term, target, unselected, null)) : primaryFact;
                var finding = ComplianceEngine.RejectSelection(independent.Finding, context.SelectedBranch);
                return independent with { Finding = finding };
            }
            bool IsUnvisitedObservationKey(string key) {
                string prefix = occurrence.Pointer + "/evidence/licenses/";
                if(unvisitedObservationEntries is not { } range || !key.StartsWith(prefix, StringComparison.Ordinal))
                    return false;
                var entry = key.AsSpan(prefix.Length);
                int separator = entry.IndexOf('/');
                if(separator <= 0)
                    return false;
                var number = entry[..separator];
                if(!int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out int index) ||
                    index < range.Start || index >= range.End || !number.SequenceEqual(index.ToString(CultureInfo.InvariantCulture)))
                    return false;
                var slot = entry[separator..];
                return slot.SequenceEqual("/expression") || slot.SequenceEqual("/license/id");
            }
            ComplianceEvaluation EvaluatePrimary(Term term, ProjectedSource? primary, ComplianceContext primaryContext,
                Dictionary<(int Start, int Length), int>? entries) {
                if(primary?.Unavailable == true)
                    return primary.Evaluation ?? ComplianceEngine.Result(policy, unselected, null, new(Unknown, LimitExceeded), complete: false);
                if(entries is not null && primary?.Comparable is { } syntax && policy.Rules.GetProfile(context.Profile) is { } profile) {
                    var evaluator = new ExpressionEvaluation(policy, profile, primaryContext, syntax, token);
                    return ComplianceEngine.Result(policy, primaryContext, term.Text, evaluator.RunBound(entries));
                }
                return EvaluateSource(term, primary?.Field, primaryContext);
            }
            DecisionFact? PairConflict(ConclusionEvaluation comparison, ProjectedSource observed, bool hasContextChoice) {
                var conflict = comparison.Inputs.Conflict;
                if(conflict is null && hasContextChoice && comparison.Comparison.OriginalMatch != ConclusionOriginalMatch.Equal) {
                    var finding = new ComplianceFinding(Review, SourceConflict) { Span = observed.Comparable!.Root.Span };
                    conflict = new(observed.Pointer, finding, observed.Term.Text);
                    Record(conflict);
                }
                if(conflict is null)
                    return null;
                var findingWithObservation = conflict.Finding with { ConflictingObservations = [observed.Term.Text!] };
                return conflict with { Finding = findingWithObservation };
            }
            DecisionFact? FindPresence(ProjectedSource? primary, ProjectedSource? paired, bool pairAlreadyChecked) {
                ComplianceEngine.TryProfile(policy, context, out var prohibited);
                if(prohibited.IsEmpty)
                    return null;
                DecisionFact? first = null;
                if(paired is not null && !pairAlreadyChecked) {
                    var declared = ReadPresence(paired, prohibited);
                    var concluded = ReadPresence(primary!, prohibited);
                    first = declared ?? concluded;
                }
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    if(paired is not null && (source == primary || source == paired))
                        continue;
                    if(!interpretation.AllPresence && (source != primary || source.Malformed))
                        continue;
                    var current = ReadPresence(source, prohibited);
                    first ??= current;
                }
                return first;
            }
            DecisionFact? ReadPresence(ProjectedSource source, PolicyPresence prohibited) {
                DecisionFact? first = null;
                if(source.Field?.Expression is { } expression) {
                    foreach(var (finding, term) in ExpressionEvaluation.FindPresence(expression, policy, prohibited, token)) {
                        var hit = Record(new(source.Pointer, finding, source.Term.Text, term));
                        first ??= hit;
                    }
                }
                else if(source.Term is { Kind: TermKind.Name, Text: { } name } && !source.Unavailable &&
                    policy.Rules.Names.TryGetValue(name, out var rule) && rule.License is { } target && !IsFileReference(name)) {
                    var rewrite = policy.Rules.Terms.Rewrite(new(target));
                    foreach(var (key, _) in rewrite.PresenceTerms()) {
                        if(!prohibited.Contains(key))
                            continue;
                        var finding = ExpressionEvaluation.PresenceFinding(rewrite, key, prohibited.Global.Contains(key))
                            with { Operand = name, AliasTarget = target };
                        var hit = Record(new(source.Pointer, finding, name, key));
                        first ??= hit;
                    }
                }
                return first;
            }
            DecisionFact? FindConflicts(ProjectedSource? primary, int substantive) {
                var texts = ImmutableArray.CreateBuilder<string>();
                string? canonical = null;
                var primaryRule = NameRule(primary);
                DecisionFact? malformed = null;
                DecisionFact? firstConflict = null;
                DecisionFact? repeated = null;
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    if(source.Role != CycloneDxLicenseRole.Observation || !IsSubstantive(source))
                        continue;
                    if(source.Malformed && malformed is null)
                        malformed = new(source.Pointer, source.Evaluation!.Finding with { Decision = Review }, source.Term.Text);
                    if(primary is null || primary.Unavailable)
                        continue;
                    if(substantive > 1) {
                        var multiple = Record(new(source.Pointer, new(Review, MultipleEntries)));
                        repeated ??= multiple;
                    }
                    if(source.Term.Text is not { } text || source.Unavailable)
                        continue;
                    if(!source.Malformed && SameTerms(primary, source, primaryRule, ref canonical))
                        continue;
                    texts.Add(text);
                    var conflict = Record(new(source.Pointer, new(Review, SourceConflict)));
                    firstConflict ??= conflict;
                }
                var result = firstConflict ?? malformed ?? repeated;
                return result is null ? null : result with { Finding = result.Finding with { ConflictingObservations = texts.ToImmutable() } };
            }
            bool SameTerms(ProjectedSource primary, ProjectedSource observed, NamedRule? primaryRule, ref string? canonical) {
                if(primary.Term.Text == observed.Term.Text && (primary.Term.Kind == observed.Term.Kind ||
                    primary.Term.Kind != TermKind.Name && observed.Term.Kind != TermKind.Name))
                    return true;
                if(observed.Term.Kind == TermKind.Name)
                    return primaryRule is not null && ReferenceEquals(primaryRule, NameRule(observed));
                if(observed.Field?.Expression is not { } other)
                    return false;
                if(canonical is null) {
                    var original = primary.Field?.Expression;
                    if(original is null && primaryRule?.License is { } alias)
                        original = SpdxLicenseFieldReader.Read(alias, policy.ParseOptions, token).Expression;
                    canonical = original is null ? "" : Canonical(original);
                }
                return canonical.Length != 0 && canonical == Canonical(other);
            }
            string Canonical(SpdxParsedExpression syntax) {
                return SpdxExpressionFormatter.FormatCanonicalCasing(syntax, SpdxLicenseRegistry.Default, token);
            }
            NamedRule? NameRule(ProjectedSource? source) {
                return source?.Term is { Kind: TermKind.Name, Text: { } text } &&
                    policy.Rules.Names.TryGetValue(text, out var rule) ? rule : null;
            }
            static bool IsSubstantive(ProjectedSource source) {
                return !source.FileOnly && !(source.Form == CycloneDxLicenseForm.Collection && !source.Malformed);
            }
            DecisionFact Record(DecisionFact fact) {
                if(recorded is not null) {
                    var cause = new CycloneDxLicenseCause(fact.Key, fact.Finding, fact.ProhibitedTerm);
                    if(recorded.Add(cause))
                        causes!.Add(cause);
                }
                return fact;
            }
            void Publish(ImmutableArray<CycloneDxComponentEvidence>.Builder? details, ConclusionEvaluation? conclusion,
                CycloneDxLicenseCause effective, string? actionPointer) {
                if(details is null)
                    return;
                var retained = ImmutableArray.CreateBuilder<CycloneDxLicenseSource>(sources.Count);
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    if(source.Skipped)
                        continue;
                    var evaluation = source.Evaluation ?? IndependentEvaluation(source, conclusion);
                    retained.Add(new(source.Pointer, source.Role, source.Form, source.RawValue, source.RawEntry,
                        source.Acknowledgement, evaluation));
                }
                var coverage = new CycloneDxEvidenceCoverage(exhausted is null, firstSkipped);
                details.Add(new(occurrence, interpretation.Mode, interpretation.AllPresence, retained.ToImmutable(),
                    conclusion, requested, effective, causes!.ToImmutable(), actionPointer, coverage));
            }
            ComplianceEvaluation IndependentEvaluation(ProjectedSource source, ConclusionEvaluation? conclusion) {
                if(conclusion is not null) {
                    if(source.Pointer == conclusion.Comparison.Conclusion.Key)
                        return WithoutPresence(conclusion.ConcludedEvaluation);
                    if(source.Pointer == conclusion.Comparison.Declaration.Key && conclusion.Comparison.SuppliedSelection is null)
                        return WithoutPresence(conclusion.DeclarationEvaluation);
                }
                return EvaluateSource(source.Term, source.Field, unselected);
            }
            static ComplianceEvaluation WithoutPresence(ComplianceEvaluation evaluation) {
                // The shared evaluator retains the ordinary source at the root of its presence wrapper.
                if(evaluation.Finding.Reason != ProhibitedPresence)
                    return evaluation;
                var finding = evaluation.Finding.Children[0];
                var key = evaluation.SourceKey;
                var actions = key is null ? null : new DecisionFact(key, finding, evaluation.SourceText);
                return evaluation.WithProjection(finding, evaluation.EffectiveProfile, key, actions);
            }
        }
    }
}
