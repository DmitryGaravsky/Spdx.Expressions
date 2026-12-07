using System;
using Spdx.Expressions;

namespace Spdx.Compliance {
    /// <summary>The form of license evidence supplied by the caller.</summary>
    public enum LicenseEvidenceKind {
        /// <summary>An SPDX expression field, possibly absent or malformed.</summary>
        Expression,
        /// <summary>An asserted SPDX license identifier.</summary>
        Identifier,
        /// <summary>Material without an asserted SPDX interpretation.</summary>
        Uninterpreted,
        /// <summary>A known occurrence whose content is unavailable.</summary>
        Unavailable
    }
    /// <summary>The caller's attribution of a license evidence occurrence.</summary>
    public enum LicenseEvidenceRole {
        /// <summary>The caller supplied no role.</summary>
        Unspecified,
        /// <summary>A license statement attributed to a declaring source.</summary>
        Declared,
        /// <summary>Evidence observed in an inspected source.</summary>
        Observed,
        /// <summary>A license conclusion asserted by the caller.</summary>
        Concluded
    }
    /// <summary>The caller's assertion about whether an occurrence applies to the subject of evaluation.</summary>
    public enum LicenseEvidenceApplicability {
        /// <summary>Applicability has not been established.</summary>
        Unknown,
        /// <summary>The occurrence applies to the subject.</summary>
        Applicable,
        /// <summary>The occurrence does not apply to the subject.</summary>
        NotApplicable
    }
    /// <summary>An immutable, caller-attributed occurrence of license evidence.</summary>
    public sealed record LicenseEvidence {
        LicenseEvidence(string key, LicenseEvidenceKind kind, string? text, SpdxParsedExpression? parsedExpression = null) {
            ArgumentException.ThrowIfNullOrWhiteSpace(key);
            Key = key;
            Kind = kind;
            Text = text;
            ParsedExpression = parsedExpression;
        }
        /// <summary>Gets the nonempty caller-local key for this individual occurrence, compared ordinally.</summary>
        public string Key { get; }
        /// <summary>Gets the supplied form of evidence.</summary>
        public LicenseEvidenceKind Kind { get; }
        /// <summary>Gets the exact supplied text, or null when the caller supplied no text.</summary>
        public string? Text { get; }
        /// <summary>Gets the original caller-supplied parse, when provided through <see cref="FromParsed"/>.</summary>
        public SpdxParsedExpression? ParsedExpression { get; }
        /// <summary>Gets or initializes the caller's role attribution. Defaults to <see cref="LicenseEvidenceRole.Unspecified"/>.</summary>
        public LicenseEvidenceRole Role {
            get;
            init {
                if(!Enum.IsDefined(value))
                    throw new ArgumentOutOfRangeException(nameof(Role));
                field = value;
            }
        }
        /// <summary>Gets or initializes the caller's applicability assertion. Defaults to <see cref="LicenseEvidenceApplicability.Unknown"/>.</summary>
        public LicenseEvidenceApplicability Applicability {
            get;
            init {
                if(!Enum.IsDefined(value))
                    throw new ArgumentOutOfRangeException(nameof(Applicability));
                field = value;
            }
        }
        /// <summary>Gets or initializes a nonempty caller-local key that occurrences from the same origin can share.</summary>
        public string? OriginKey {
            get;
            init {
                if(value is not null)
                    ArgumentException.ThrowIfNullOrWhiteSpace(value, nameof(OriginKey));
                field = value;
            }
        }
        /// <summary>Gets or initializes a caller-supplied location within the origin.</summary>
        public string? Location { get; init; }
        /// <summary>Gets or initializes the caller-supplied SHA-256 digest of the source content as 64 hexadecimal digits.
        /// Initialization checks the format and preserves the supplied casing. The caller verifies the digest against the content.</summary>
        public string? ContentSha256 {
            get;
            init {
                const string message = "A content SHA-256 digest must contain 64 hexadecimal digits.";
                if(value is not null && !Input.IsDigest(value))
                    throw new ArgumentException(message, nameof(ContentSha256));
                field = value;
            }
        }
        /// <summary>Gets or initializes the nonempty identity of the SPDX document that scopes references in this occurrence, when known.</summary>
        public string? Document {
            get;
            init {
                if(value is not null)
                    ArgumentException.ThrowIfNullOrWhiteSpace(value, nameof(Document));
                field = value;
            }
        }
        /// <summary>Gets or initializes the zero-based UTF-16 offset of the exact expression or identifier text in the decoded source.
        /// The fragment length is <see cref="Text"/>.Length, including zero for an empty field.
        /// Use null when the text has no exact source offset, for example when an identifier was inferred from other evidence.</summary>
        /// <exception cref="ArgumentException">An offset was supplied without expression or identifier text.</exception>
        /// <exception cref="ArgumentOutOfRangeException">The offset is negative or the fragment end exceeds <see cref="int.MaxValue"/>.</exception>
        public int? ExpressionStart {
            get;
            init {
                if(value is int start) {
                    const string message = "An expression start requires an expression or identifier with source text.";
                    if(Kind is not (LicenseEvidenceKind.Expression or LicenseEvidenceKind.Identifier) || Text is null)
                        throw new ArgumentException(message, nameof(ExpressionStart));
                    if(start < 0 || start > int.MaxValue - Text.Length)
                        throw new ArgumentOutOfRangeException(nameof(ExpressionStart));
                }
                field = value;
            }
        }
        /// <summary>Records the exact expression field without parsing. Null records an absent field.</summary>
        public static LicenseEvidence FromExpression(string key, string? expression) {
            return new(key, LicenseEvidenceKind.Expression, expression);
        }
        /// <summary>Records an existing parse with its complete original text, including outer whitespace.</summary>
        public static LicenseEvidence FromParsed(string key, SpdxParsedExpression expression) {
            ArgumentNullException.ThrowIfNull(expression);
            return new(key, LicenseEvidenceKind.Expression, expression.SourceText, expression);
        }
        /// <summary>Records an asserted SPDX license identifier verbatim without validating it.</summary>
        public static LicenseEvidence FromIdentifier(string key, string identifier) {
            ArgumentNullException.ThrowIfNull(identifier);
            return new(key, LicenseEvidenceKind.Identifier, identifier);
        }
        /// <summary>Records material whose SPDX interpretation has not been asserted, with verbatim text when supplied.</summary>
        public static LicenseEvidence Uninterpreted(string key, string? text = null) {
            return new(key, LicenseEvidenceKind.Uninterpreted, text);
        }
        /// <summary>Records an occurrence whose content the caller could not acquire.</summary>
        public static LicenseEvidence Unavailable(string key) {
            return new(key, LicenseEvidenceKind.Unavailable, null);
        }
    }
}
