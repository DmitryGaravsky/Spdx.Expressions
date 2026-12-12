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
            ProjectedSource? primary;
            ProjectedSource? observed;
            bool singlePrimary;
            int substantive;
            DecisionFact? presence;
            DecisionFact? rejection;
            DecisionFact? related;
            List<DecisionFact>? presenceHits;
            bool rejectionRecorded;
            bool presenceRecorded;
            bool selectionRetained;
            internal ComponentCompliance Run(JsonElement component, ImmutableArray<CycloneDxComponentEvidence>.Builder? details,
                CycloneDxOccurrenceOptions? options) {
                if(details is not null) {
                    causes = ImmutableArray.CreateBuilder<CycloneDxLicenseCause>();
                    recorded = new(new LicenseCauseEquality(token, budget.Work));
                }
                var declaration = Clone(component.Get("licenses"));
                var evidence = component.Get("evidence");
                var observations = Clone(evidence.Get("licenses"));
                string declarationPointer = occurrence.Pointer + "/licenses";
                string evidencePointer = occurrence.Pointer + "/evidence";
                bool legacy = details is null && interpretation is { Mode: CycloneDxConclusionMode.Legacy, AllPresence: false };
                singlePrimary = declaration.ValueKind == JsonValueKind.Array && declaration.GetArrayLength() == 1;
                var primaryEvaluation = ComplianceEngine.Result(policy, unselected, null, new(Unknown, LimitExceeded), complete: false);
                string primaryPointer = declarationPointer;
                Term term = default;
                DecisionInputs? inputs = null;
                ConclusionEvaluation? comparison = null;
                DecisionFact? conflict = null;
                CorrectionFinding? correction = null;
                CorrectionClaim claim = default;
                ImmutableArray<CycloneDxLicenseSource> retained = [];
                bool applicable = false;
                bool startedPresence = false;
                if(budget.WorkStop is { } workStop)
                    Skip(occurrence.Pointer, workStop);
                else if(budget.ProjectionStop is { } projectionStop)
                    Skip(occurrence.Pointer, projectionStop);
                else {
                    try {
                        budget.Work.TakeWork();
                        Collect(declaration, declarationPointer, CycloneDxLicenseRole.Primary);
                        term = primary?.Term ?? ReadDeclaration(declaration);
                        primaryPointer = primary?.Pointer ?? declarationPointer;
                        activePointer = primaryPointer;
                        if(legacy && context.OrSelections is { } batch &&
                            (context.SelectedBranch is not null || SelectionBinding.HasKnownMismatch(batch, term.Text, token))) {
                            rejection = new(primaryPointer, new(Invalid, SelectionMismatch) { Selection = context.SelectedBranch }, term.Text);
                        }
                        var primaryContext = legacy ? context : unselected;
                        primaryEvaluation = EvaluatePrimary(term, primary, primaryContext, null, useCached: !legacy, legacy: legacy);
                        if(!primaryEvaluation.IsComplete)
                            exhausted ??= DecisionFact.From(primaryPointer, primaryEvaluation);
                        if(primary is not null && primaryContext == unselected)
                            primary.Independent = primaryEvaluation;
                        if(legacy) {
                            startedPresence = true;
                            ComplianceEngine.TryProfile(policy, context, out var prohibited);
                            if(primary is { Malformed: false } && !prohibited.IsEmpty)
                                ReadPresence(primary, prohibited, null, firstOnly: true);
                        }
                        if(budget.ProjectionStop is null) {
                            activePointer = occurrence.Pointer + "/properties";
                            if(primary?.Skipped != true)
                                correction = ReadCorrection(component, policy, token, out claim, options, budget.Work, term.Text);
                            if(evidence.ValueKind is JsonValueKind.Undefined or JsonValueKind.Object)
                                Collect(observations, evidencePointer + "/licenses", CycloneDxLicenseRole.Observation);
                            else if(!legacy) {
                                var malformed = Clone(evidence);
                                AddSource(evidencePointer, CycloneDxLicenseRole.Observation, CycloneDxLicenseForm.Collection,
                                    malformed, malformed, new(WrongField, Invalid));
                            }
                        }
                        if(legacy) {
                            if(budget.ProjectionStop is null && term.Text is not null && primaryEvaluation.IsComplete &&
                                primaryEvaluation.Finding.Reason != ProfileUnconfigured)
                                conflict = FindLegacyConflict(primary!, primaryPointer);
                        }
                        else {
                            applicable = interpretation.Mode != CycloneDxConclusionMode.Legacy && unvisitedObservationEntries is null &&
                                substantive == 1 && CanAssessRole(primary, "concluded") && CanAssessRole(observed, "declared");
                            var primaryFact = DecisionFact.From(primaryPointer, primaryEvaluation);
                            var binding = BindChoices(primaryFact, term, applicable, out var primaryBinding, out bool hasContextChoice);
                            if(applicable && observed?.Comparable is not null) {
                                activePointer = observed.Pointer;
                                observed.Independent = EvaluatePrimary(observed.Term, observed, unselected, null);
                                related = DecisionFact.From(observed.Pointer, observed.Independent);
                                if(rejection?.Key == observed.Pointer)
                                    rejection = RejectChoice(related);
                            }
                            startedPresence = true;
                            var pairPresence = FindPresence(applicable ? observed : null);
                            if(budget.ProjectionStop is null) {
                                if(applicable && exhausted is null)
                                    comparison = Compare(primary!, observed!, hasContextChoice, binding, pairPresence);
                                if(comparison is not null) {
                                    inputs = comparison.Inputs;
                                    if(!hasContextChoice)
                                        rejection = inputs.Rejection;
                                }
                                if(context.SelectedBranch is not null && !IsMixedChoice(hasContextChoice) || primaryBinding.Entries is not null) {
                                    activePointer = primaryPointer;
                                    var selectedContext = context.OrSelections is not null ? unselected : context;
                                    var selected = EvaluatePrimary(term, primary, selectedContext, primaryBinding.Entries, useCached: false);
                                    if(selected.Finding.Reason == SelectionMismatch)
                                        rejection ??= DecisionFact.From(primaryPointer, selected);
                                    else
                                        primaryEvaluation = selected;
                                }
                                if(comparison is not null && hasContextChoice)
                                    inputs = inputs! with {
                                        Primary = DecisionFact.From(primaryPointer, primaryEvaluation),
                                        Related = comparison.Inputs.Primary,
                                        UseRelatedOutcome = false
                                    };
                            }
                            RecordAnalysis(primaryEvaluation, primaryPointer, comparison);
                            if(budget.ProjectionStop is null) {
                                conflict = comparison is not null ? PairConflict(comparison, observed!, hasContextChoice) :
                                    applicable ? null : FindConflicts(primary, substantive);
                                RecordPresenceCauses();
                            }
                            retained = PublishSources(details, comparison);
                        }
                    }
                    catch(EvidenceLimitException error) {
                        string pointer = error.SourceKey ?? activePointer;
                        if(error.CompletedFinding is { } completed && pointer == primaryPointer)
                            primaryEvaluation = ComplianceEngine.Result(policy, unselected, term.Text, completed);
                        else if(error.CompletedFinding is { } completedRelated && applicable && observed?.Pointer == pointer)
                            related = DecisionFact.From(pointer, completedRelated, observed.Term.Text);
                        Stop(error);
                        if(!startedPresence && budget.WorkStop is null)
                            FindPresenceAfterProjectionStop(applicable ? observed : null);
                        retained = RetainPublishedSources(details);
                    }
                }
                var fact = DecisionFact.From(primaryPointer, primaryEvaluation);
                var correctionFailure = CorrectionFailure(occurrence, correction);
                var pending = exhausted is null ? PendingCorrection(fact, term, occurrence, policy, correction, claim) : null;
                inputs ??= new(fact) { Related = related };
                inputs = inputs with {
                    Presence = presence ?? inputs.Presence,
                    Rejection = rejection ?? inputs.Rejection,
                    Exhaustion = exhausted,
                    Conflict = conflict,
                    CorrectionFailure = correctionFailure,
                    PendingCorrection = pending
                };
                if(legacy && presence is { } legacyPresence) {
                    var finding = primary?.Term.Kind == TermKind.Name ? legacyPresence.Finding with {
                        Operand = null,
                        Children = context.OrSelections is null ? [] : [new(Invalid, SelectionMismatch) { Selection = context.SelectedBranch }]
                    } : legacyPresence.Finding with { Children = [fact.Finding], Selection = context.SelectedBranch };
                    fact = legacyPresence with { Finding = finding };
                }
                var resolution = legacy && localLimits.Count == 0
                    ? DecisionResolution.ResolveLegacy(fact, conflict, exhausted is null, correctionFailure, pending,
                        preserveLegacyActions: policy.Identity.SchemaVersion == 1)
                    : DecisionResolution.Resolve(inputs);
                var evaluation = resolution.Project(primaryEvaluation);
                Publish(details, comparison, retained, resolution, evaluation, correctionFailure);
                token.ThrowIfCancellationRequested();
                return new(occurrence, declaration, observations, evaluation, correction);
            }
            bool IsMixedChoice(bool hasContextChoice) {
                return requested is not null && hasContextChoice ||
                    context.OrSelections is not null && context.SelectedBranch is not null;
            }
            SelectionBinding BindChoices(DecisionFact primaryFact, Term term, bool paired, out SelectionBinding primaryBinding,
                out bool hasContextChoice) {
                hasContextChoice = context.OrSelections is not null || context.SelectedBranch is not null;
                var target = paired ? observed : primary;
                bool mixed = IsMixedChoice(hasContextChoice);
                activePointer = target?.Pointer ?? primaryFact.Key;
                if(requested is not null) {
                    const int textUnitsPerWork = 4096;
                    long length = (long)requested.SourceKey.Length + requested.Selections.SourceText.Length;
                    budget.Work.TakeWork(requested.Selections.Selections.Length + (length + textUnitsPerWork - 1) / textUnitsPerWork);
                    selectionRetained = true;
                }
                var binding = mixed ? default : BindProjectedSelection(primary, observed, primaryFact.Key, substantive, paired, out target);
                primaryBinding = !paired ? binding : default;
                if(!mixed && context.OrSelections is { } batch) {
                    activePointer = primaryFact.Key;
                    primaryBinding = SelectionBinding.Bind(batch, term.Text, primary?.Comparable, primary?.Unavailable == true, token, budget.Work);
                }
                if(binding.Rejected || primaryBinding.Rejected || mixed) {
                    var rejectedSource = requested is null ? primary : target;
                    // A known mismatch can precede the independent assessment of the observed declaration.
                    if(rejectedSource is null || rejectedSource == primary)
                        rejection = RejectChoice(primaryFact);
                    else if(rejectedSource.Independent is { } independent)
                        rejection = RejectChoice(DecisionFact.From(rejectedSource.Pointer, independent));
                    else {
                        var mismatch = new ComplianceFinding(Invalid, SelectionMismatch) { Selection = context.SelectedBranch };
                        rejection = new(rejectedSource.Pointer, mismatch, rejectedSource.Term.Text);
                    }
                }
                return binding;
            }
            DecisionFact RejectChoice(DecisionFact basis) {
                var finding = ComplianceEngine.RejectSelection(basis.Finding, context.SelectedBranch);
                return basis with { Finding = finding };
            }
            ConclusionEvaluation? Compare(ProjectedSource primary, ProjectedSource observed, bool hasContextChoice,
                SelectionBinding binding, List<DecisionFact>? pairPresence) {
                if(primary.Comparable is not { } conclusion || observed.Comparable is not { } original)
                    return null;
                activePointer = observed.Pointer;
                string? scope = string.IsNullOrWhiteSpace(unselected.Document) ? null : unselected.Document;
                var declaredSource = new ComplianceExpressionSource(observed.Pointer, original, scope);
                var concludedSource = new ComplianceExpressionSource(primary.Pointer, conclusion, scope);
                var trust = interpretation.Mode == CycloneDxConclusionMode.AcceptUniqueSelection && !hasContextChoice
                    ? ConclusionTrustMode.AcceptUniqueSelection : ConclusionTrustMode.Audit;
                var evaluation = new ConclusionPolicyEvaluation(declaredSource, concludedSource, policy, unselected, trust, token, budget.Work);
                budget.Work.TakeWork(pairPresence?.Count ?? 0);
                try {
                    return evaluation.Run(hasContextChoice ? null : requested, observed.Independent, primary.Independent, PresenceFacts(),
                        hasContextChoice ? default(SelectionBinding) : binding);
                }
                catch(EvidenceLimitException error) {
                    if(evaluation.CompletedComparison is { } completed) {
                        var agreement = ConclusionPolicyEvaluation.GetAgreement(completed, trust);
                        var disagreement = ConclusionPolicyEvaluation.GetDisagreement(completed, agreement, binding.Rejected, complete: true);
                        if(disagreement is not null)
                            AddKnownCause(new(primary.Pointer, disagreement, primary.Term.Text));
                        if(agreement is not (ConclusionAgreement.SuppliedSelection or ConclusionAgreement.InferredSelection))
                            error.CompletedFinding = null;
                    }
                    throw;
                }
                IEnumerable<(ComplianceExpressionSource Source, ComplianceFinding Finding, string Term)> PresenceFacts() {
                    if(pairPresence is null)
                        yield break;
                    foreach(var hit in pairPresence) {
                        token.ThrowIfCancellationRequested();
                        yield return (hit.Key == observed.Pointer ? declaredSource : concludedSource, hit.Finding, hit.ProhibitedTerm!);
                    }
                }
            }
            static bool CanAssessRole(ProjectedSource? source, string acknowledgement) {
                // A limit can leave an expression unavailable. A known non-expression cannot form a pair.
                return source is { IsExpressionSlot: true, ValidShape: true, EligibleAcknowledgementPlacement: true } &&
                    source.Acknowledgement == acknowledgement && (source.Unavailable || source.Comparable is not null);
            }
            SelectionBinding BindProjectedSelection(ProjectedSource? primary, ProjectedSource? observed, string primaryPointer,
                int substantive, bool paired, out ProjectedSource? target) {
                target = paired ? observed : primary;
                if(requested is null)
                    return default;
                bool knownCandidate = substantive == 1 && CanAssessRole(observed, "declared");
                bool roleUnavailable = unvisitedObservationEntries.HasValue &&
                    interpretation.Mode != CycloneDxConclusionMode.Legacy && CanAssessRole(primary, "concluded") &&
                    (substantive == 0 || knownCandidate);
                if(roleUnavailable && knownCandidate && requested.SourceKey == observed!.Pointer)
                    target = observed;
                else if(roleUnavailable && substantive == 0 && IsUnvisitedObservationKey(requested.SourceKey))
                    return new(null, SelectionBindingStatus.Unavailable);
                string expectedKey = target?.Pointer ?? primaryPointer;
                var binding = SelectionBinding.Bind(requested, expectedKey, target?.Term.Text, target?.Comparable,
                    target?.Unavailable == true, token, budget.Work);
                // A checked batch remains conditional until the source's role is known.
                return roleUnavailable && !binding.Rejected ? new(null, SelectionBindingStatus.Unavailable) : binding;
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
                Dictionary<(int Start, int Length), int>? entries, bool useCached = true, bool legacy = false) {
                if(primary?.Unavailable == true) {
                    var unavailable = primary.Evaluation?.Finding ?? new(Unknown, LimitExceeded);
                    return ComplianceEngine.ProjectFieldFailure(primary.Term.Text, policy, primaryContext, unavailable, token, complete: false);
                }
                if(entries is not null && primary?.Comparable is { } syntax && policy.Rules.GetProfile(context.Profile) is { } profile)
                    return ComplianceEngine.EvaluateBoundExpression(syntax, policy, profile, primaryContext, entries, token, budget.Work);
                if(useCached && primary?.Independent is { } independent)
                    return independent;
                if(legacy)
                    return EvaluateTerm(term, occurrence, policy, primaryContext, token, primary?.Field, legacyPresence: true, budget.Work);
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
            void FindPresenceAfterProjectionStop(ProjectedSource? paired) {
                try {
                    FindPresence(paired);
                }
                catch(EvidenceLimitException error) {
                    Stop(error);
                }
            }
            List<DecisionFact>? FindPresence(ProjectedSource? paired) {
                ComplianceEngine.TryProfile(policy, context, out var prohibited);
                if(prohibited.IsEmpty)
                    return null;
                List<DecisionFact>? pairHits = null;
                if(paired is not null) {
                    pairHits = new();
                    ReadPresence(paired, prohibited, pairHits);
                    ReadPresence(primary!, prohibited, pairHits);
                }
                if(!interpretation.AllPresence) {
                    if(paired is null && primary is { Malformed: false })
                        ReadPresence(primary, prohibited, null);
                    return pairHits;
                }
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    activePointer = source.Pointer;
                    budget.Work.TakeWork();
                    if(paired is not null && (source == primary || source == paired))
                        continue;
                    ReadPresence(source, prohibited, null);
                }
                return pairHits;
            }
            void ReadPresence(ProjectedSource source, PolicyPresence prohibited, List<DecisionFact>? pairHits, bool firstOnly = false) {
                activePointer = source.Pointer;
                budget.Work.TakeWork();
                if(source.Field?.Expression is { } expression) {
                    foreach(var (finding, term, rewrite, original) in ExpressionEvaluation.FindPresenceFacts(expression, policy,
                        prohibited, token, budget.Work)) {
                        var hit = new DecisionFact(source.Pointer, finding with { Span = original.Span, Kind = original.Kind }, source.Term.Text, term);
                        var prior = presence;
                        presence ??= hit;
                        if(budget.ProjectionStop is null) {
                            try {
                                var projected = ExpressionEvaluation.WithOperand(finding, expression.SourceText, original.Span,
                                    original.Kind, token, budget.Work);
                                if(rewrite.RuleTarget is not null)
                                    projected = projected with { TermAlias = rewrite.Evidence(budget.Work, original.Span) };
                                hit = hit with { Finding = projected };
                            }
                            catch(EvidenceLimitException error) {
                                Stop(error);
                            }
                        }
                        if(prior is null)
                            presence = hit;
                        RecordPresence(hit, pairHits);
                        if(firstOnly)
                            return;
                    }
                }
                else if(source.Term is { Kind: TermKind.Name, Text: { } name } && !source.Unavailable &&
                    policy.Rules.Names.TryGetValue(name, out var rule) && rule.License is { } target && !IsFileReference(name)) {
                    var rewrite = policy.Rules.Terms.Rewrite(new(target));
                    foreach(var (match, key, _) in prohibited.Find(rewrite, token, budget.Work)) {
                        var finding = match with { Operand = name, AliasTarget = target };
                        var hit = new DecisionFact(source.Pointer, finding, name, key);
                        var prior = presence;
                        presence ??= hit;
                        if(budget.ProjectionStop is null && rewrite.RuleTarget is not null) {
                            try {
                                hit = hit with { Finding = finding with { TermAlias = rewrite.Evidence(budget.Work) } };
                            }
                            catch(EvidenceLimitException error) {
                                Stop(error);
                            }
                        }
                        if(prior is null)
                            presence = hit;
                        RecordPresence(hit, pairHits);
                        if(firstOnly)
                            return;
                    }
                }
            }
            void RecordPresence(DecisionFact hit, List<DecisionFact>? pairHits) {
                if(budget.ProjectionStop is not null || pairHits is null && causes is null)
                    return;
                budget.Work.TakeWork();
                if(pairHits is not null) {
                    pairHits.Add(hit);
                }
                if(causes is not null)
                    (presenceHits ??= new()).Add(hit);
            }
            void RecordPresenceCauses() {
                if(presenceHits is null)
                    return;
                foreach(var hit in presenceHits) {
                    token.ThrowIfCancellationRequested();
                    Record(hit);
                    presenceRecorded = true;
                }
            }
            DecisionFact? FindLegacyConflict(ProjectedSource original, string pointer) {
                var rule = NameRule(original);
                string? canonical = null;
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    activePointer = source.Pointer;
                    budget.Work.TakeWork();
                    if(source.Role != CycloneDxLicenseRole.Observation || !source.ValidShape || source.FileOnly ||
                        source.Skipped || source.Term.Text is not { } text || SameTerms(original, source, rule, ref canonical))
                        continue;
                    return new(pointer, new(Review, SourceConflict) { ConflictingObservations = [text] });
                }
                return null;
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
                    activePointer = source.Pointer;
                    budget.Work.TakeWork();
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
                    var conflict = Record(new(source.Pointer, new(Review, SourceConflict)));
                    texts.Add(text);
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
                    canonical = original is null ? "" : Canonical(original, primary.Pointer, primary.Field?.Expression is not null);
                }
                return canonical.Length != 0 && canonical == Canonical(other, observed.Pointer);
            }
            string Canonical(SpdxParsedExpression syntax, string pointer, bool sourceSpan = true) {
                activePointer = pointer;
                int count = 0;
                // Reserve the formatter's output, including spaces it inserts between adjacent tokens.
                foreach(var node in syntax.Root.EnumerateNodes(token)) {
                    budget.Work.TakeWork(span: sourceSpan ? node.Span : null);
                    count += node switch {
                        SpdxGroupExpression => 2,
                        SpdxAndExpression and => (and.Operands.Count - 1) * " AND ".Length,
                        SpdxOrExpression or => (or.Operands.Count - 1) * " OR ".Length,
                        SpdxWithExpression with => " WITH ".Length + with.ExceptionSpan.Length,
                        _ => node.Span.Length
                    };
                }
                budget.Work.TakeProjectedCharacters(count, sourceSpan ? syntax.Root.Span : null);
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
                    activePointer = fact.Key;
                    budget.Work.TakeWork();
                    var cause = new CycloneDxLicenseCause(fact.Key, fact.Finding, fact.ProhibitedTerm);
                    if(recorded.Add(cause))
                        causes!.Add(cause);
                }
                return fact;
            }
            void RecordAnalysis(ComplianceEvaluation primaryEvaluation, string primaryPointer, ConclusionEvaluation? comparison) {
                if(causes is null || budget.ProjectionStop is not null)
                    return;
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    activePointer = source.Pointer;
                    budget.Work.TakeWork();
                    if(source.Evaluation is { } fieldEvaluation && (source.Malformed || !fieldEvaluation.IsComplete))
                        Record(DecisionFact.From(source.Pointer, fieldEvaluation));
                }
                if(comparison is not null) {
                    foreach(var cause in comparison.Causes) {
                        token.ThrowIfCancellationRequested();
                        Record(DecisionFact.From(cause.Source.Key, cause.Finding, cause.Source.Expression.SourceText, cause.ProhibitedTerm));
                    }
                }
                else if(related is not null)
                    Record(related);
                if(primaryEvaluation.IsComplete || localLimits.Count == 0)
                    Record(DecisionFact.From(primaryPointer, primaryEvaluation));
                if(rejection is not null) {
                    Record(rejection);
                    rejectionRecorded = true;
                }
                if(exhausted is not null && localLimits.Count == 0)
                    Record(exhausted);
            }
            void AddKnownCause(DecisionFact fact) {
                causes?.Add(new(fact.Key, fact.Finding, fact.ProhibitedTerm));
            }
            void Publish(ImmutableArray<CycloneDxComponentEvidence>.Builder? details, ConclusionEvaluation? conclusion,
                ImmutableArray<CycloneDxLicenseSource> retained, DecisionResolution resolution, ComplianceEvaluation evaluation,
                DecisionFact? correctionFailure) {
                if(details is null)
                    return;
                if(correctionFailure is not null)
                    AddKnownCause(resolution.Effective.Finding.Reason == CorrectionMismatch ? resolution.Effective : correctionFailure);
                if(budget.WorkStop is not null || budget.ProjectionStop is not null) {
                    if(rejection is not null && !rejectionRecorded)
                        AddKnownCause(rejection);
                    if(presence is not null && !presenceRecorded)
                        AddKnownCause(presence);
                }
                var effective = new CycloneDxLicenseCause(resolution.Effective.Key, evaluation.Finding, resolution.Effective.ProhibitedTerm);
                var coverage = new CycloneDxEvidenceCoverage(exhausted is null, firstSkipped) { Limits = localLimits.ToImmutable() };
                details.Add(new(occurrence, interpretation.Mode, interpretation.AllPresence, retained, conclusion,
                    selectionRetained ? requested : null, effective, causes!.ToImmutable(), evaluation.ActionSourceKey, coverage));
            }
            ImmutableArray<CycloneDxLicenseSource> PublishSources(ImmutableArray<CycloneDxComponentEvidence>.Builder? details,
                ConclusionEvaluation? conclusion) {
                if(details is null)
                    return [];
                if(budget.ProjectionStop is not null)
                    return RetainPublishedSources(details);
                var retained = ImmutableArray.CreateBuilder<CycloneDxLicenseSource>(sources.Count);
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    activePointer = source.Pointer;
                    if(source.Skipped)
                        continue;
                    var evaluation = source.Independent;
                    if(evaluation is null) {
                        budget.Work.TakeWork();
                        evaluation = IndependentEvaluation(source, conclusion);
                    }
                    source.Independent = evaluation;
                    retained.Add(PublishSource(source, evaluation));
                }
                return retained.ToImmutable();
            }
            ImmutableArray<CycloneDxLicenseSource> RetainPublishedSources(ImmutableArray<CycloneDxComponentEvidence>.Builder? details) {
                if(details is null)
                    return [];
                var retained = ImmutableArray.CreateBuilder<CycloneDxLicenseSource>();
                foreach(var source in sources) {
                    token.ThrowIfCancellationRequested();
                    if(source.Independent is { } evaluation)
                        retained.Add(PublishSource(source, evaluation));
                }
                return retained.ToImmutable();
            }
            static CycloneDxLicenseSource PublishSource(ProjectedSource source, ComplianceEvaluation evaluation) {
                return new(source.Pointer, source.Role, source.Form, source.RawValue, source.RawEntry, source.Acknowledgement, evaluation);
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
