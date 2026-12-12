using System;
using System.Collections.Immutable;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Threading;

namespace Spdx.Compliance {
    /// <summary>Reads CycloneDX JSON 1.6 and evaluates license declarations at component occurrences.</summary>
    public static class CycloneDxComplianceAnalyzer {
        const string ByteLimitMessage = "The CycloneDX input exceeds the configured byte limit.";
        const string DepthLimitMessage = "The CycloneDX input exceeds the configured JSON depth limit.";
        const string FormatMessage = "Expected a CycloneDX JSON 1.6 document.";
        /// <summary>Analyzes a stream from its current position and leaves it open. Per-occurrence context
        /// replaces the default context when the supplied callback returns a value for that occurrence.
        /// With verification enabled, supply choices for recorded conclusions through <see cref="AnalyzeDetailed"/>.
        /// Legacy context choices retain their primary-field target. Use <see cref="ComplianceEvaluation.SourceKey"/>
        /// to locate the original decoded string for the result's finding tree.</summary>
        /// <exception cref="ArgumentException">The shared context contains an OR selection set, or verification is enabled and it contains a legacy branch.</exception>
        /// <exception cref="IOException">The input stream could not be read.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static CycloneDxReport Analyze(Stream document, CompliancePolicy policy, ComplianceContext? context = null,
            ComplianceLimits? limits = null, Func<ComponentOccurrence, ComplianceContext?>? contextForComponent = null,
            CancellationToken cancellationToken = default) {
            return AnalyzeCore(document, policy, context, limits, contextForComponent, null, null, null, cancellationToken);
        }
        /// <summary>Analyzes CycloneDX while retaining each occurrence's source coordinates, coverage and conclusion evidence.
        /// Analysis options override the policy preset. Occurrence options override the analysis settings independently.</summary>
        /// <remarks>The input remains open. Use a source-bound replay request to select an observed declaration.
        /// Legacy per-occurrence context choices always target the primary field. Assign <see cref="ComplianceContext.Document"/>
        /// to assert the common reference scope of fields in this occurrence.</remarks>
        /// <exception cref="ArgumentException">The shared context contains a choice.</exception>
        /// <exception cref="ArgumentOutOfRangeException">An option or limit is unsupported.</exception>
        /// <exception cref="IOException">The input stream could not be read.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static CycloneDxDetailedReport AnalyzeDetailed(Stream document, CompliancePolicy policy,
            CycloneDxEvidenceOptions? options = null, ComplianceContext? context = null, ComplianceLimits? limits = null,
            Func<ComponentOccurrence, ComplianceContext?>? contextForComponent = null,
            Func<ComponentOccurrence, CycloneDxOccurrenceOptions?>? optionsForComponent = null,
            CancellationToken cancellationToken = default) {
            var evidence = ImmutableArray.CreateBuilder<CycloneDxComponentEvidence>();
            var report = AnalyzeCore(document, policy, context, limits, contextForComponent, options, optionsForComponent,
                evidence, cancellationToken);
            var analysis = evidence.Count == 0 ? CycloneDxAnalysisIdentity.Empty : new CycloneDxAnalysisIdentity();
            for(int index = 0; index < evidence.Count; index++) {
                cancellationToken.ThrowIfCancellationRequested();
                evidence[index] = evidence[index] with { Binding = new(analysis, index) };
            }
            cancellationToken.ThrowIfCancellationRequested();
            return new(report with { Analysis = analysis }, evidence.ToImmutable());
        }
        static CycloneDxReport AnalyzeCore(Stream document, CompliancePolicy policy, ComplianceContext? context, ComplianceLimits? limits,
            Func<ComponentOccurrence, ComplianceContext?>? contextForComponent, CycloneDxEvidenceOptions? options,
            Func<ComponentOccurrence, CycloneDxOccurrenceOptions?>? optionsForComponent,
            ImmutableArray<CycloneDxComponentEvidence>.Builder? evidence, CancellationToken cancellationToken) {
            ArgumentNullException.ThrowIfNull(policy);
            if(context?.OrSelections is not null)
                throw new ArgumentException("Supply OR selection sets through the per-component context callback.", nameof(context));
            if(context?.SelectedBranch is not null && (evidence is not null || policy.VerifyConclusions))
                throw new ArgumentException("Supply legacy branch choices through the per-component context callback.", nameof(context));
            limits ??= new();
            limits.ValidateCycloneDx();
            var mode = policy.VerifyConclusions ? CycloneDxConclusionMode.AcceptUniqueSelection : CycloneDxConclusionMode.Legacy;
            var interpretation = new CycloneDxInterpretation(mode, policy.VerifyConclusions).With(options);
            JsonDocument json;
            try {
                var bytes = Input.Read(document, limits.MaxInputBytes, cancellationToken);
                json = Input.Parse(bytes, limits.MaxJsonDepth, cancellationToken);
            }
            catch(InputLimitException) {
                return Failure(policy, CycloneDxIssueCode.InputLimit, ByteLimitMessage, limits.MaxInputBytes);
            }
            catch(InputDepthException) {
                return Failure(policy, CycloneDxIssueCode.DepthLimit, DepthLimitMessage, limits.MaxJsonDepth);
            }
            catch(JsonException exception) {
                return Failure(policy, CycloneDxIssueCode.InvalidJson, exception.Message);
            }
            using(json) {
                var root = json.RootElement;
                if(root.Text("bomFormat") != "CycloneDX" || root.Text("specVersion") != "1.6")
                    return Failure(policy, CycloneDxIssueCode.UnsupportedDocument, FormatMessage);
                var budget = new CycloneDxEvidenceBudget(limits);
                var traversal = new ComponentTraversal(policy, context ?? new(), limits.MaxFindings, contextForComponent,
                    interpretation, optionsForComponent, evidence, budget, cancellationToken);
                return traversal.Run(root);
            }
        }
        static CycloneDxReport Failure(CompliancePolicy policy, CycloneDxIssueCode code, string message, int? limit = null) {
            var issue = new CycloneDxIssue(code, "", message) { Limit = limit, ObservedLowerBound = limit + 1L };
            return new(policy.Identity, [], [issue], false, 0, 0);
        }
    }
    sealed class ComponentTraversal(CompliancePolicy policy, ComplianceContext fallback, int maximum,
        Func<ComponentOccurrence, ComplianceContext?>? contextForComponent, CycloneDxInterpretation defaults,
        Func<ComponentOccurrence, CycloneDxOccurrenceOptions?>? optionsForComponent,
        ImmutableArray<CycloneDxComponentEvidence>.Builder? evidence, CycloneDxEvidenceBudget budget, CancellationToken token) {
        const string ExpectedObject = "Expected a JSON object at this location.";
        const string ExpectedTools = "Expected an object containing tool components or a legacy array of tool records.";
        const string ExpectedArray = "Expected an array of component objects.";
        const string FindingLimit = "The report exceeds its configured component or issue limit.";
        readonly ImmutableArray<ComponentCompliance>.Builder findings = ImmutableArray.CreateBuilder<ComponentCompliance>();
        readonly ImmutableArray<CycloneDxIssue>.Builder issues = ImmutableArray.CreateBuilder<CycloneDxIssue>();
        bool complete = true;
        bool stopped;
        int tools;
        internal CycloneDxReport Run(JsonElement root) {
            var metadata = root.Get("metadata");
            if(metadata.ValueKind == JsonValueKind.Object) {
                var component = metadata.Get("component");
                if(component.ValueKind != JsonValueKind.Undefined)
                    Visit(component, "/metadata/component", ComponentRole.Root);
            }
            else if(metadata.ValueKind != JsonValueKind.Undefined)
                Invalid("/metadata", ExpectedObject);
            VisitArray(root.Get("components"), "/components", ComponentRole.Component);
            var toolNodes = metadata.Get("tools");
            if(toolNodes.ValueKind == JsonValueKind.Object)
                VisitArray(toolNodes.Get("components"), "/metadata/tools/components", ComponentRole.Tool);
            else if(toolNodes.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Array))
                Invalid("/metadata/tools", ExpectedTools);
            token.ThrowIfCancellationRequested();
            return new(policy.Identity, findings.ToImmutable(), issues.ToImmutable(), complete, findings.Count - tools, tools) {
                EvidenceLimits = budget.Diagnostics
            };
        }
        void VisitArray(JsonElement collection, string pointer, ComponentRole role) {
            if(stopped || collection.ValueKind == JsonValueKind.Undefined)
                return;
            if(collection.ValueKind != JsonValueKind.Array) {
                Invalid(pointer, ExpectedArray);
                return;
            }
            int index = 0;
            foreach(var node in collection.EnumerateArray()) {
                if(stopped)
                    return;
                string childPointer = pointer + "/" + index.ToString(CultureInfo.InvariantCulture);
                Visit(node, childPointer, role);
                index++;
            }
        }
        void Visit(JsonElement node, string pointer, ComponentRole role) {
            token.ThrowIfCancellationRequested();
            if(node.ValueKind != JsonValueKind.Object) {
                Invalid(pointer, ExpectedObject);
                return;
            }
            if(findings.Count == maximum) {
                Stop(pointer);
                return;
            }
            var occurrence = new ComponentOccurrence(pointer, role, node.Text("bom-ref"), node.Text("name"),
                node.Text("version"), node.Text("type"), node.Text("purl"));
            var context = contextForComponent?.Invoke(occurrence) ?? fallback;
            token.ThrowIfCancellationRequested();
            var options = optionsForComponent?.Invoke(occurrence);
            token.ThrowIfCancellationRequested();
            if(options?.CorrectionArtifactKind is { } kind)
                ArgumentException.ThrowIfNullOrWhiteSpace(kind, nameof(options));
            else if(options?.CorrectionSubject is not null)
                throw new ArgumentException("Supply the declared correction artifact kind with a trusted subject.", nameof(options));
            var interpretation = defaults.With(options?.Evidence);
            var analysis = new ComponentLicenses.EvidenceEvaluation(occurrence, policy, context, interpretation,
                options?.Selection, budget, token);
            var result = analysis.Run(node, evidence, options);
            findings.Add(result);
            complete &= result.Evaluation.IsComplete;
            if(role == ComponentRole.Tool)
                tools++;
            var childRole = role == ComponentRole.Tool ? role : ComponentRole.Nested;
            VisitArray(node.Get("components"), pointer + "/components", childRole);
        }
        void Invalid(string pointer, string message) {
            if(stopped)
                return;
            if(issues.Count == maximum) {
                Stop(pointer);
                return;
            }
            complete = false;
            issues.Add(new(CycloneDxIssueCode.InvalidStructure, pointer, message));
        }
        void Stop(string pointer) {
            stopped = true;
            complete = false;
            issues.Add(new(CycloneDxIssueCode.FindingLimit, pointer, FindingLimit) {
                Limit = maximum,
                ObservedLowerBound = maximum + 1L
            });
        }
    }
}
