using System.Collections.Immutable;

namespace Spdx.Compliance {
    sealed class CycloneDxEvidenceBudget(ComplianceLimits limits) {
        readonly ImmutableArray<CycloneDxEvidenceLimit>.Builder diagnostics = ImmutableArray.CreateBuilder<CycloneDxEvidenceLimit>();
        CycloneDxEvidenceLimit? entries;
        internal EvidenceBudget Work { get; } = new(limits);
        internal CycloneDxEvidenceLimit? WorkStop { get; private set; }
        internal CycloneDxEvidenceLimit? ProjectionStop { get; private set; }
        internal ImmutableArray<CycloneDxEvidenceLimit> Diagnostics => diagnostics.ToImmutable();
        internal CycloneDxEvidenceLimit? TakeEntry(string component, string pointer) {
            if(entries is null && Work.TryTakeEntry() is { } limit)
                entries = Add(component, pointer, limit);
            return entries;
        }
        internal CycloneDxEvidenceLimit? TakeText(int length, string component, string pointer, CycloneDxEvidenceLimit? recorded) {
            if(Work.TryTakeInputCharacters(length) is not { } limit)
                return null;
            return recorded ?? Add(component, pointer, limit);
        }
        internal CycloneDxEvidenceLimit Stop(string component, string pointer, LicenseEvidenceLimitExceeded limit) {
            if(limit.Kind == LicenseEvidenceLimitKind.EvaluationWork)
                return WorkStop ??= Add(component, pointer, limit);
            return ProjectionStop ??= Add(component, pointer, limit);
        }
        CycloneDxEvidenceLimit Add(string component, string pointer, LicenseEvidenceLimitExceeded limit) {
            var diagnostic = new CycloneDxEvidenceLimit(component, pointer, limit);
            diagnostics.Add(diagnostic);
            return diagnostic;
        }
    }
}
