using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Spdx.Expressions;

namespace Spdx.Compliance.Examples {
    static class NamedLicenseExample {
        const string RequiredArray = "Expected a namedLicenses array.";
        const string RequiredLicense = "Expected a license mapping.";
        const string NoncanonicalLicense = "Configured license differs from the canonical term";
        const string UnsupportedLicense = "Expected an active SPDX license ID";
        const string ControlCharacter = "Name contains a control character.";
        const string DuplicateName = "Duplicate name under ordinal case-insensitive comparison";
        internal static int Run() {
            const string settings = """
                {"schemaVersion":2,"id":"example-named-licenses","namedLicenses":[
                  {"names":["Example MIT License","MIT in example form"],"license":"MIT"},
                  {"names":["Example BSD Terms"],"license":"BSD-2-Clause"},
                  {"names":["Example MIT Grant"],"license":"MIT"}]}
                """;
            var policy = LoadPolicy(settings);
            foreach(var rule in policy.GetNamedLicenseRules())
                Console.WriteLine($"Rule: {string.Join(", ", rule.Names)} -> {rule.License}");
            var index = BuildStrictIndex(policy, settings);
            string[] observedNames = [
                "Example MIT License", "  mit in EXAMPLE form  ", "Example BSD Terms", "Example MIT Grant", "Unknown name", "  "
            ];
            foreach(string name in observedNames) {
                string? license = Lookup(index, name);
                Console.WriteLine($"Lookup [{name}] = {license ?? "(no match)"}");
            }
            bool rejected = ShowRejection("Case collision", """
                [{"names":["Example Terms"],"license":"MIT"},{"names":["EXAMPLE TERMS"],"license":"MIT"}]
                """);
            rejected &= ShowRejection("Noncanonical target", """[{"names":["Example Terms"],"license":"mit"}]""");
            rejected &= ShowRejection("Deprecated target", """[{"names":["Example Terms"],"license":"GPL-2.0"}]""");
            rejected &= ShowRejection("Plus term", """[{"names":["Example Terms"],"license":"GPL-2.0-only+"}]""");
            rejected &= ShowRejection("Control character", """[{"names":["Example\tTerms"],"license":"MIT"}]""");
            rejected &= ShowRejection("Names-only rule", """[{"names":["Example Terms"]}]""");
            rejected &= ShowRejection("Owner-only rule", """[{"names":["Example Terms"],"owner":"Example Owner"}]""");
            rejected &= ShowRejection("Missing array", null);
            rejected &= ShowRejection("Null array", "null");
            return rejected ? 0 : 1;
        }
        static CompliancePolicy LoadPolicy(string settings) {
            using(var stream = new MemoryStream(Encoding.UTF8.GetBytes(settings), writable: false)) {
                return CompliancePolicy.Load(stream);
            }
        }
        static FrozenDictionary<string, string> BuildStrictIndex(CompliancePolicy policy, string settings) {
            // This application's configuration requires the array even when the policy has no named rules.
            using(var document = JsonDocument.Parse(settings)) {
                if(!document.RootElement.TryGetProperty("namedLicenses", out var groups) || groups.ValueKind != JsonValueKind.Array)
                    throw new InvalidDataException(RequiredArray);
            }
            var registry = SpdxLicenseRegistry.Default;
            var index = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach(var rule in policy.GetNamedLicenseRules()) {
                if(rule.Owner is not null || rule.DeclaredLicense is not { } declared || rule.License is not { } license)
                    throw new InvalidDataException(RequiredLicense);
                if(declared != license)
                    throw new InvalidDataException($"{NoncanonicalLicense} ('{declared}' -> '{license}').");
                if(!registry.TryGetLicense(license, out var entry) || entry.IsDeprecated || entry.Identifier != license)
                    throw new InvalidDataException($"{UnsupportedLicense} ('{license}').");
                foreach(string name in rule.Names) {
                    if(name.Any(char.IsControl))
                        throw new InvalidDataException(ControlCharacter);
                    if(!index.TryAdd(name, license))
                        throw new InvalidDataException($"{DuplicateName} ('{name}').");
                }
            }
            return index.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
        }
        static string? Lookup(FrozenDictionary<string, string> index, string? name) {
            return !string.IsNullOrWhiteSpace(name) && index.TryGetValue(name.Trim(), out string? license) ? license : null;
        }
        static bool ShowRejection(string label, string? groups) {
            string settings = groups is null ? """{"schemaVersion":2,"id":"example-named-licenses"}""" : $$"""
                {"schemaVersion":2,"id":"example-named-licenses","namedLicenses":{{groups}}}
                """;
            // Each fixture first passes native validation so the rejection comes from the application's rules.
            var policy = LoadPolicy(settings);
            try {
                BuildStrictIndex(policy, settings);
            }
            catch(InvalidDataException exception) {
                Console.WriteLine($"{label}: {exception.Message}");
                return true;
            }
            const string unexpected = "Unexpectedly accepted.";
            Console.WriteLine($"{label}: {unexpected}");
            return false;
        }
    }
}
