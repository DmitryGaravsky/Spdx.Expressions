using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spdx.Compliance.Examples {
    static class PersistenceExample {
        const string SelectionFormat = "spdx-compliance-selection";
        const string InvalidSelection = "Invalid or unsupported saved selection.";
        const int MaxBytes = 1024 * 1024;
        // These contracts belong to this example application. Keep zero coordinates and indexes explicit.
        sealed record SavedSelection(string Format, int Version, string SourceKey, string SourceText, JsonElement Selections);
        sealed record Entry(int Start, int Length, int OperandIndex);
        static readonly JsonSerializerOptions SelectionJson = new(JsonSerializerDefaults.Strict) {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            MaxDepth = 3
        };
        internal static byte[] Save(ConclusionSelection request) {
            var batch = request.Selections;
            var choices = batch.Selections.Select(item => new Entry(item.Start, item.Length, item.OperandIndex));
            var entries = JsonSerializer.SerializeToElement(choices, SelectionJson);
            var saved = new SavedSelection(SelectionFormat, 1, request.SourceKey, batch.SourceText, entries);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(saved, SelectionJson);
            if(bytes.Length > MaxBytes)
                throw new JsonException(InvalidSelection);
            return bytes;
        }
        internal static ConclusionSelection Read(ReadOnlySpan<byte> utf8) {
            if(utf8.Length > MaxBytes)
                throw new JsonException(InvalidSelection);
            var saved = JsonSerializer.Deserialize<SavedSelection>(utf8, SelectionJson);
            if(saved is not { Format: SelectionFormat, Version: 1 } || string.IsNullOrWhiteSpace(saved.SourceKey) ||
                saved.Selections.ValueKind != JsonValueKind.Array || saved.Selections.GetArrayLength() > OrSelectionSet.MaxEntries)
                throw new JsonException(InvalidSelection);
            var choices = new List<OrSelection>();
            foreach(var value in saved.Selections.EnumerateArray()) {
                var item = value.Deserialize<Entry>(SelectionJson);
                if(item is not { Start: >= 0, Length: > 0, OperandIndex: >= 0 })
                    throw new JsonException(InvalidSelection);
                choices.Add(new(item.Start, item.Length, item.OperandIndex));
            }
            var batch = new OrSelectionSet(saved.SourceText, choices);
            return new(saved.SourceKey, batch);
        }
        static object Project(LicenseEvidenceEvaluation result) {
            var evaluation = result.EffectiveEvaluation;
            return new {
                evaluation.Policy,
                evaluation.RegistryIdentity,
                evaluation.Profile,
                evaluation.EffectiveProfile,
                evaluation.SourceKey,
                evaluation.SourceText,
                evaluation.Finding.Decision,
                evaluation.Finding.Reason,
                evaluation.Finding.SelectedIndex,
                result.IsComplete,
                result.Coverage,
                result.HasRequestedSelection,
                result.RequestedSelection,
                Relationship = result.Conclusion?.Comparison.Relationship,
                evaluation.AreActionsSuppressed,
                evaluation.ActionSourceKey,
                evaluation.ActionSourceText,
                Actions = evaluation.GetActionSummary(),
                Causes = result.Causes.Select(cause => new {
                    IsDecisive = ReferenceEquals(cause, result.EffectiveCause),
                    cause.EvidenceIndex,
                    cause.EvidenceKey,
                    cause.Finding.Decision,
                    cause.Finding.Reason,
                    cause.Finding.Span,
                    cause.ProhibitedTerm,
                    cause.Limit,
                    Diagnostics = cause.Finding.Diagnostics.Select(item => new {
                        item.Code,
                        item.Severity,
                        item.Span,
                        item.Message,
                        item.Limit
                    })
                })
            };
        }
        internal static int Run() {
            const string text = "MIT OR Apache-2.0";
            var batch = new OrSelectionSet(text, [new(0, text.Length, 0)]);
            byte[] bytes = Save(new ConclusionSelection("declaration", batch));
            var choice = Read(bytes);
            // The input and policy come from the current scan, independently of the saved choice.
            var declaration = LicenseEvidence.FromExpression("declaration", "MIT OR Apache-2.0");
            using(var settings = new MemoryStream("""{"schemaVersion":2,"id":"example","allow":["MIT","Apache-2.0"]}"""u8.ToArray())) {
                var policy = CompliancePolicy.Load(settings);
                var open = ComplianceEngine.EvaluateEvidence(declaration, policy);
                var options = new LicenseEvidenceOptions { Selection = choice, Conclusion = LicenseEvidence.FromExpression("conclusion", "MIT") };
                var replay = ComplianceEngine.EvaluateEvidence(declaration, policy, options: options);
                var changed = LicenseEvidence.FromExpression("declaration", "Apache-2.0 OR MIT");
                var stale = ComplianceEngine.EvaluateEvidence(changed, policy, options: options);
                var limited = ComplianceEngine.EvaluateEvidence(declaration, policy, options: options,
                    limits: new() { MaxLicenseEvidenceCharacters = 1 });
                var report = new {
                    Format = "spdx-compliance-report",
                    Version = 1,
                    Saved = JsonSerializer.Deserialize<JsonElement>(bytes),
                    Open = Project(open),
                    Replay = Project(replay),
                    Stale = Project(stale),
                    Limited = Project(limited)
                };
                var json = new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
                Console.WriteLine(JsonSerializer.Serialize(report, json));
                return 0;
            }
        }
    }
}
