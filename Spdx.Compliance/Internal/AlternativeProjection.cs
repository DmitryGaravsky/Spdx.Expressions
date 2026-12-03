using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Threading;
using Spdx.Expressions;
using static Spdx.Compliance.ComplianceRouteAvailability;
using static Spdx.Compliance.ComplianceRouteParticipation;

namespace Spdx.Compliance {
    static class AlternativeProjection {
        internal static ComplianceAlternativeNode Build(ComplianceFinding finding, ComplianceRouteParticipation participation,
            CancellationToken token, ref bool hasOpenChoices) {
            token.ThrowIfCancellationRequested();
            if(finding.Children.IsEmpty)
                return new(finding, AtomAvailability(finding), participation, []);
            bool disjunction = finding.Kind == SpdxExpressionKind.Or;
            bool open = disjunction && finding.SelectedIndex is null;
            hasOpenChoices |= open && participation != Discarded;
            var children = ImmutableArray.CreateBuilder<ComplianceAlternativeNode>(finding.Children.Length);
            var availability = finding.Kind switch {
                SpdxExpressionKind.And => Available,
                SpdxExpressionKind.Or or SpdxExpressionKind.Group => Unavailable,
                _ => AtomAvailability(finding)
            };
            for(int index = 0; index < finding.Children.Length; index++) {
                var childParticipation = participation;
                if(disjunction && participation != Discarded)
                    childParticipation = open ? Contingent : finding.SelectedIndex == index ? participation : Discarded;
                var child = Build(finding.Children[index], childParticipation, token, ref hasOpenChoices);
                children.Add(child);
                switch(finding.Kind) {
                    case SpdxExpressionKind.And when child.Availability < availability:
                    case SpdxExpressionKind.Or when open && child.Availability > availability:
                    case SpdxExpressionKind.Or when finding.SelectedIndex == index:
                    case SpdxExpressionKind.Group:
                        availability = child.Availability;
                        break;
                }
            }
            return new(finding, availability, participation, children.MoveToImmutable());
        }
        static ComplianceRouteAvailability AtomAvailability(ComplianceFinding finding) {
            return finding.Decision switch {
                ComplianceDecision.Allow => Available,
                ComplianceDecision.Conditional => RequiresEvidence,
                _ => Unavailable
            };
        }
        internal static void FindPreferred(ComplianceAlternativeNode node, ComplianceLicensePreferences preferences,
            CancellationToken token, ref RankedAlternative best) {
            token.ThrowIfCancellationRequested();
            if(node.Availability != Available)
                return;
            var finding = node.Finding;
            switch(finding.Kind) {
                case SpdxExpressionKind.Or:
                case SpdxExpressionKind.Group:
                    foreach(var child in node.Children)
                        FindPreferred(child, preferences, token, ref best);
                    break;
                case SpdxExpressionKind.License when finding is { CanonicalLicenseId: { } id, IsDeprecated: false } &&
                    !finding.Operand!.EndsWith('+'):
                    // These findings carry the exact SPDX license token, including an adjacent or-later suffix.
                    best.HasEligibleLicense = true;
                    if(preferences.TryRank(id, out int rank) && (best.Finding is null || rank < best.Rank)) {
                        best.Finding = finding;
                        best.Rank = rank;
                    }
                    break;
            }
        }
        internal static void CollectChoices(ComplianceAlternativeNode node, SpdxSourceSpan? preferred, List<OrSelection> entries,
            CancellationToken token) {
            token.ThrowIfCancellationRequested();
            switch(node.Finding.Kind) {
                case SpdxExpressionKind.Or:
                    var span = node.Finding.Span!.Value;
                    int index = node.Finding.SelectedIndex ?? ChooseChild(node.Children, preferred, token);
                    entries.Add(new(span, index));
                    CollectChoices(node.Children[index], preferred, entries, token);
                    break;
                case SpdxExpressionKind.And:
                case SpdxExpressionKind.Group:
                    foreach(var child in node.Children)
                        CollectChoices(child, preferred, entries, token);
                    break;
            }
        }
        static int ChooseChild(ImmutableArray<ComplianceAlternativeNode> children, SpdxSourceSpan? preferred, CancellationToken token) {
            for(int index = 0; index < children.Length; index++) {
                token.ThrowIfCancellationRequested();
                var child = children[index];
                if(child.Availability != Available)
                    continue;
                // Direct operands have disjoint source ranges, so the winning occurrence identifies a single path.
                var span = child.Finding.Span!.Value;
                if(preferred is null || (preferred.Value.Start >= span.Start && preferred.Value.Start < span.Start + span.Length))
                    return index;
            }
            const string message = "An available OR has no child on the requested route.";
            throw new InvalidOperationException(message);
        }
    }
    struct RankedAlternative {
        internal bool HasEligibleLicense;
        internal ComplianceFinding? Finding;
        internal int Rank;
    }
}
