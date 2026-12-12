using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceDecision;
using static Spdx.Compliance.ComplianceReason;

namespace Spdx.Compliance {
    static partial class ComponentLicenses {
        internal sealed partial class EvidenceEvaluation(ComponentOccurrence occurrence, CompliancePolicy policy,
            ComplianceContext context, CycloneDxInterpretation interpretation, ConclusionSelection? requested,
            CycloneDxEvidenceBudget budget, CancellationToken token) {
            readonly List<ProjectedSource> sources = new();
            readonly ComplianceContext unselected = new() {
                Profile = context.Profile,
                Document = context.Document,
                References = context.References,
                Delivery = context.Delivery,
                Ownership = context.Ownership
            };
            string? firstSkipped;
            DecisionFact? exhausted;
            string activePointer = occurrence.Pointer;
            CycloneDxEvidenceLimit? textLimit;
            readonly ImmutableArray<CycloneDxEvidenceLimit>.Builder localLimits = ImmutableArray.CreateBuilder<CycloneDxEvidenceLimit>();
            (int Start, int End)? unvisitedObservationEntries;
            void Collect(JsonElement collection, string pointer, CycloneDxLicenseRole role) {
                int length = collection.ValueKind == JsonValueKind.Array ? collection.GetArrayLength() : 0;
                if(length == 0) {
                    var term = ReadDeclaration(collection);
                    AddSource(pointer, role, CycloneDxLicenseForm.Collection, collection, collection, term);
                    return;
                }
                int index = 0;
                foreach(var entry in collection.EnumerateArray()) {
                    token.ThrowIfCancellationRequested();
                    string entryPointer = pointer + "/" + index.ToString(CultureInfo.InvariantCulture);
                    if(budget.TakeEntry(occurrence.Pointer, entryPointer) is { } limit) {
                        Skip(entryPointer, limit);
                        if(length == 1)
                            CollectUnavailable(entry, entryPointer, role);
                        else if(role == CycloneDxLicenseRole.Observation)
                            unvisitedObservationEntries = (index, length);
                        return;
                    }
                    activePointer = entryPointer;
                    budget.Work.TakeWork();
                    CollectEntry(entry, entryPointer, role);
                    index++;
                }
            }
            void CollectUnavailable(JsonElement entry, string pointer, CycloneDxLicenseRole role) {
                if(!TryReadTermSlot(entry, out var value, out var kind))
                    return;
                var license = entry.Get("license");
                var owner = kind == TermKind.Expression ? entry : license;
                var other = kind == TermKind.Expression ? license : entry;
                string slot = pointer + SlotSuffix(kind);
                var form = kind switch {
                    TermKind.Expression => CycloneDxLicenseForm.Expression,
                    TermKind.Id => CycloneDxLicenseForm.Id,
                    _ => CycloneDxLicenseForm.Name
                };
                AddUnavailable(value, entry, slot, role, form, kind, true, owner.Text("acknowledgement"),
                    other.Get("acknowledgement").ValueKind == JsonValueKind.Undefined);
            }
            void CollectEntry(JsonElement entry, string pointer, CycloneDxLicenseRole role) {
                var expression = entry.Get("expression");
                var license = entry.Get("license");
                bool validShape = TryReadTermSlot(entry, out _, out _);
                if(expression.ValueKind != JsonValueKind.Undefined)
                    CollectSlot(expression, entry, pointer + "/expression", role, CycloneDxLicenseForm.Expression, validShape, entry, license);
                if(license.ValueKind == JsonValueKind.Object) {
                    var id = license.Get("id");
                    var name = license.Get("name");
                    if(id.ValueKind != JsonValueKind.Undefined)
                        CollectSlot(id, entry, pointer + "/license/id", role, CycloneDxLicenseForm.Id, validShape, license, entry);
                    if(name.ValueKind != JsonValueKind.Undefined)
                        CollectSlot(name, entry, pointer + "/license/name", role, CycloneDxLicenseForm.Name, validShape, license, entry);
                    if(id.ValueKind == JsonValueKind.Undefined && name.ValueKind == JsonValueKind.Undefined)
                        AddSource(pointer + "/license", role, CycloneDxLicenseForm.Entry, license, entry, new(WrongField, Invalid));
                }
                else if(license.ValueKind != JsonValueKind.Undefined)
                    AddSource(pointer + "/license", role, CycloneDxLicenseForm.Entry, license, entry, new(WrongField, Invalid));
                else if(expression.ValueKind == JsonValueKind.Undefined)
                    AddSource(pointer, role, CycloneDxLicenseForm.Entry, entry, entry, new(WrongField, Invalid));
            }
            void CollectSlot(JsonElement value, JsonElement entry, string pointer, CycloneDxLicenseRole role,
                CycloneDxLicenseForm form, bool validShape, JsonElement acknowledgementOwner, JsonElement otherOwner) {
                activePointer = pointer;
                // Reserve the field inspection and the source result, including retention after a later stop.
                budget.Work.TakeWork(2);
                string? acknowledgement = acknowledgementOwner.Text("acknowledgement");
                if(value.ValueKind != JsonValueKind.String) {
                    AddSource(pointer, role, form, value, entry, new(WrongField, Invalid), acknowledgement);
                    return;
                }
                var kind = form switch {
                    CycloneDxLicenseForm.Expression => TermKind.Expression,
                    CycloneDxLicenseForm.Id => TermKind.Id,
                    _ => TermKind.Name
                };
                bool eligiblePlacement = otherOwner.Get("acknowledgement").ValueKind == JsonValueKind.Undefined;
                // With no remaining text budget, one UTF-16 unit is enough to prove a nonempty field exceeds it.
                bool nonemptyWithoutCapacity = budget.Work.AllInputCharactersUsed && !value.ValueEquals("");
                string text = nonemptyWithoutCapacity ? "" : value.GetString()!;
                int characters = nonemptyWithoutCapacity ? 1 : text.Length;
                if(budget.TakeText(characters, occurrence.Pointer, pointer, textLimit) is { } limit) {
                    textLimit = limit;
                    Skip(pointer, limit);
                    AddUnavailable(value, entry, pointer, role, form, kind, validShape, acknowledgement, eligiblePlacement);
                    return;
                }
                var field = kind == TermKind.Name ? null : SpdxLicenseFieldReader.Read(text, policy.ParseOptions, token);
                var term = new Term(text, kind);
                ComplianceEvaluation? evaluated = null;
                var syntax = field?.Expression;
                bool nameNeedsFieldFinding = kind == TermKind.Name &&
                    (text.Length > policy.ParseOptions.MaxInputLength || string.IsNullOrWhiteSpace(text));
                if(!validShape || nameNeedsFieldFinding || kind != TermKind.Name &&
                    ComplianceEngine.AdmittedFieldExpression(field, kind == TermKind.Id) is null) {
                    if(!validShape && syntax is not null) {
                        // The complete parse remains available for presence even when the entry itself is ambiguous.
                        evaluated = ComplianceEngine.Result(policy, unselected, text, new(Invalid, WrongField));
                    }
                    else {
                        evaluated = EvaluateSource(term, field, unselected);
                        if(!validShape && evaluated.Finding.Reason != WrongField)
                            evaluated = evaluated.WithProjection(new(Invalid, WrongField) { Children = [evaluated.Finding] },
                                evaluated.EffectiveProfile);
                    }
                }
                Add(new(pointer, role, form, value, entry, acknowledgement, term, field, validShape, eligiblePlacement, evaluated));
            }
            void AddUnavailable(JsonElement value, JsonElement entry, string pointer, CycloneDxLicenseRole role,
                CycloneDxLicenseForm form, TermKind kind, bool validShape, string? acknowledgement, bool eligiblePlacement) {
                var term = new Term(null, kind, null, Unknown);
                Add(new(pointer, role, form, value, entry, acknowledgement, term, null, validShape, eligiblePlacement, null,
                    Skipped: true));
            }
            void AddSource(string pointer, CycloneDxLicenseRole role, CycloneDxLicenseForm form,
                JsonElement value, JsonElement entry, Term term, string? acknowledgement = null) {
                activePointer = pointer;
                budget.Work.TakeWork();
                var evaluation = EvaluateSource(term, null, unselected);
                Add(new(pointer, role, form, value, entry, acknowledgement, term, null, false, false, evaluation));
            }
            void Add(ProjectedSource source) {
                sources.Add(source);
                if(source.Role == CycloneDxLicenseRole.Primary) {
                    if(singlePrimary && source.ValidShape)
                        primary = source;
                }
                else if(IsSubstantive(source)) {
                    substantive++;
                    observed = source;
                }
                if(source.Evaluation is { IsComplete: false } evaluation) {
                    var finding = evaluation.Finding;
                    if(finding.Reason == WrongField && !finding.Children.IsEmpty)
                        finding = finding.Children[0];
                    exhausted ??= DecisionFact.From(source.Pointer, finding, evaluation.SourceText);
                    if(source.Form == CycloneDxLicenseForm.Name)
                        firstSkipped ??= source.Pointer;
                }
            }
            void Skip(string pointer, CycloneDxEvidenceLimit limit) {
                firstSkipped ??= pointer;
                exhausted ??= new(pointer, new(Unknown, LimitExceeded));
                if(!localLimits.Contains(limit)) {
                    localLimits.Add(limit);
                    causes?.Add(new(pointer, new(Unknown, LimitExceeded) { Span = limit.Pointer == pointer ? limit.Limit.Span : null }));
                }
            }
            void Stop(EvidenceLimitException error) {
                string pointer = error.SourceKey ?? activePointer;
                Skip(pointer, budget.Stop(occurrence.Pointer, pointer, error.Limit));
            }
            ComplianceEvaluation EvaluateSource(Term term, SpdxLicenseFieldResult? field, ComplianceContext sourceContext) {
                return EvaluateTerm(term, occurrence, policy, sourceContext, token, field, legacyPresence: false, budget.Work);
            }
            sealed record ProjectedSource(string Pointer, CycloneDxLicenseRole Role, CycloneDxLicenseForm Form,
                JsonElement RawValue, JsonElement RawEntry, string? Acknowledgement, Term Term, SpdxLicenseFieldResult? Field,
                bool ValidShape, bool EligibleAcknowledgementPlacement, ComplianceEvaluation? Evaluation, bool Skipped = false) {
                internal bool Malformed => Evaluation?.Finding.Decision == Invalid;
                internal ComplianceEvaluation? Independent { get; set; } = Evaluation;
                internal bool Unavailable => Skipped || Evaluation?.IsComplete == false;
                internal bool IsExpressionSlot => Form is CycloneDxLicenseForm.Expression or CycloneDxLicenseForm.Id;
                internal bool FileOnly => ValidShape && Term is { Kind: TermKind.Name, Text: { } name } && IsFileReference(name);
                internal SpdxParsedExpression? Comparable {
                    get {
                        return ValidShape ? ComplianceEngine.AdmittedFieldExpression(Field, Term.Kind == TermKind.Id) : null;
                    }
                }
            }
        }
    }
}
