using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using Spdx.Compliance;

namespace Spdx.Compliance.Examples {
    static class ReviewExample {
        const string Declaration = "GPL-3.0-only AND (GPL-3.0-only OR LGPL-2.1-only)";
        const string Conflict = "GPL-2.0-with-classpath-exception WITH LLVM-exception";
        const string HeadingCollision = "(GPL-3.0-only OR LGPL-2.1-only) AND GPL-2.0-with-classpath-exception AND MPL-2.0";
        const string Malformed = "MIT OR )";
        internal static int Run() {
            using(var settings = new MemoryStream("""
                {"schemaVersion":2,"id":"review-example","allow":["MIT"],"preferredLicenses":["MIT"],
                 "termAliases":{"GPL-2.0-with-classpath-exception":"GPL-2.0-only WITH Classpath-exception-2.0"},
                 "termCategories":{"GPL-3.0-only":["strong"],"GPL-2.0-only":["strong"],"LGPL-2.1-only":["library"],
                   "MPL-2.0":["Exception","MixedAlternatives","quoted \"id\"\\path\nnext"]}}
                """u8.ToArray())) {
                var policy = CompliancePolicy.Load(settings);
                var alternatives = ComplianceEngine.AnalyzeAlternatives(Declaration, policy);
                var recommendation = alternatives.GetRecommendation();
                var review = alternatives.GetReviewConcerns();
                Console.WriteLine($"Open choices = {alternatives.HasOpenChoices}, route = {alternatives.Availability}, preferred ID = {recommendation.Recommendation?.LicenseId ?? "none"}");
                PrintReview(review);
                bool groupsPass = review.Status == ComplianceReviewStatus.Complete && review.Issues.IsEmpty &&
                    review.Groups is [var mixed, var category] &&
                    mixed.Kind == ComplianceReviewGroupKind.MixedAlternatives && mixed.CategoryId is null &&
                    mixed.Terms is [var mixedGpl, var lgpl] && category.Kind == ComplianceReviewGroupKind.Category &&
                    category.CategoryId == "strong" && category.Terms is [var mandatoryGpl] &&
                    IsTerm(mixedGpl, "GPL-3.0-only", 18, 12) && IsTerm(lgpl, "LGPL-2.1-only", 34, 13) &&
                    IsTerm(mandatoryGpl, "GPL-3.0-only", 0, 12) &&
                    review.Occurrences is [var first, var second, var third] &&
                    ReferenceEquals(mandatoryGpl.Occurrences[0], first) && ReferenceEquals(mixedGpl.Occurrences[0], second) &&
                    ReferenceEquals(lgpl.Occurrences[0], third);
                bool clearPass = CheckCoveredRoute(policy);
                bool conflictPass = CheckConflict(policy);
                Console.WriteLine("Group heading collisions");
                var headingCollision = ComplianceEngine.AnalyzeAlternatives(HeadingCollision, policy).GetReviewConcerns();
                PrintReview(headingCollision);
                bool unavailablePass = CheckUnavailable(policy);
                var incomplete = alternatives.GetReviewConcerns(new() { MaxGroupMemberships = 2 });
                PrintReview(incomplete);
                return alternatives.HasOpenChoices && alternatives.Availability == ComplianceRouteAvailability.Unavailable &&
                    recommendation.Recommendation is null && groupsPass && clearPass && conflictPass && unavailablePass &&
                    incomplete.Status == ComplianceReviewStatus.Incomplete && incomplete.Groups.IsEmpty &&
                    incomplete.Issues is [{ Kind: ComplianceReviewIssueKind.GroupMembershipLimit, Limit: 2, ObservedLowerBound: 3 }] ? 0 : 1;
            }
        }
        static void PrintReview(ComplianceReviewAnalysis review) {
            Console.WriteLine($"Review = {review.Status}, groups = {review.Groups.Length}");
            if(review.Status != ComplianceReviewStatus.Complete) {
                foreach(var issue in review.Issues) {
                    var diagnostic = issue.Finding?.Diagnostics.FirstOrDefault();
                    if(diagnostic is not null)
                        Console.WriteLine($"  {issue.Kind}/{issue.Reason}: {diagnostic.Code} at {diagnostic.Span.Start}+{diagnostic.Span.Length}");
                    else if(issue.Limit is int limit)
                        Console.WriteLine($"  {issue.Kind}: limit {limit}, needed at least {issue.ObservedLowerBound}");
                    else
                        Console.WriteLine($"  {issue.Kind}/{issue.Reason}");
                }
                return;
            }
            foreach(var group in review.Groups) {
                string heading = group.Kind == ComplianceReviewGroupKind.Category
                    ? $"Category {JsonSerializer.Serialize(group.CategoryId)}"
                    : group.Kind.ToString();
                Console.WriteLine($"  {heading}");
                foreach(var term in group.Terms) {
                    var positions = term.Occurrences.Select(item => $"{item.Span.Start}+{item.Span.Length}");
                    Console.WriteLine($"    {term.DisplayTerm}: {string.Join(", ", positions)}");
                }
            }
        }
        static bool IsTerm(ComplianceReviewTerm term, string expected, int start, int length) {
            return term.DisplayTerm == expected && term.Occurrences is [var item] && item.Text == expected &&
                item.Span.Start == start && item.Span.Length == length;
        }
        static bool CheckCoveredRoute(CompliancePolicy policy) {
            var alternatives = ComplianceEngine.AnalyzeAlternatives("MIT OR GPL-3.0-only", policy);
            var review = alternatives.GetReviewConcerns();
            string? preferredId = alternatives.GetRecommendation().Recommendation?.LicenseId;
            Console.WriteLine($"Available choice: {alternatives.Availability}, preferred ID = {preferredId}");
            PrintReview(review);
            return alternatives.Availability == ComplianceRouteAvailability.Available &&
                preferredId == "MIT" &&
                review.Status == ComplianceReviewStatus.Complete && review.Groups.IsEmpty &&
                review.Occurrences is [_, { Disposition: ComplianceReviewDisposition.CoveredByAvailableRoute }];
        }
        static bool CheckConflict(CompliancePolicy policy) {
            var alternatives = ComplianceEngine.AnalyzeAlternatives(Conflict, policy);
            var review = alternatives.GetReviewConcerns();
            PrintReview(review);
            if(review.Status != ComplianceReviewStatus.Complete ||
                review.Groups is not [{ Kind: ComplianceReviewGroupKind.Exception, Terms: [var term] }] ||
                term.Occurrences is not [var item])
                return false;
            Console.WriteLine($"  {item.Rewrite}/{item.Finding.Reason}: target = {item.AliasTarget?.Text}");
            return IsTerm(term, Conflict, 0, 52) && item.Rewrite == ComplianceReviewRewrite.Conflict &&
                item.Finding.Reason == ComplianceReason.AliasExceptionConflict &&
                ReferenceEquals(item.Finding, alternatives.Evaluation.Finding) &&
                item.EffectiveTerm is null && item.AliasTarget?.Text == "GPL-2.0-only WITH Classpath-exception-2.0" &&
                item.Matches is [{ Roles: ComplianceReviewRuleRoles.RejectedTargetLeft }];
        }
        static bool CheckUnavailable(CompliancePolicy policy) {
            var alternatives = ComplianceEngine.AnalyzeAlternatives(Malformed, policy);
            var review = alternatives.GetReviewConcerns();
            PrintReview(review);
            return review.Status == ComplianceReviewStatus.Unavailable && review.Groups.IsEmpty &&
                review.Issues is [{ Kind: ComplianceReviewIssueKind.Evaluation, Reason: ComplianceReason.InvalidSyntax } issue] &&
                ReferenceEquals(issue.Finding, alternatives.Evaluation.Finding) &&
                issue.Span is { Start: 7, Length: 1 } &&
                issue.Finding!.Diagnostics is [{ Code: "SPDX_PARSE_UNBALANCED_PARENTHESIS", Span: { Start: 7, Length: 1 } }];
        }
    }
}
