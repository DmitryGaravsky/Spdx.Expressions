namespace Spdx.Expressions {
    /// <summary>The parser budget identified by a limit diagnostic.</summary>
    public enum SpdxParseLimitKind {
        /// <summary>Full input length in UTF-16 code units.</summary>
        InputLength,
        /// <summary>Length of an identifier or one reference component in UTF-16 code units.</summary>
        IdentifierLength,
        /// <summary>Number of tokens.</summary>
        Tokens,
        /// <summary>Number of syntax nodes.</summary>
        Nodes,
        /// <summary>Number of concurrently open parentheses.</summary>
        ParenthesisDepth
    }
    /// <summary>Whether the diagnostic measured a complete value or stopped at a lower bound.</summary>
    public enum SpdxParseLimitMeasurement {
        /// <summary>The complete measured value is known.</summary>
        Exact,
        /// <summary>At least this much work or input was observed before parsing stopped.</summary>
        LowerBound
    }
    /// <summary>Machine-readable evidence of an exceeded inclusive parser budget.</summary>
    public sealed class SpdxParseLimitExceeded {
        internal SpdxParseLimitExceeded(SpdxParseLimitKind kind, int limit, int observed,
            SpdxParseLimitMeasurement measurement, SpdxSourceSpan span) {
            Kind = kind;
            Limit = limit;
            Observed = observed;
            Measurement = measurement;
            Span = span;
        }
        /// <summary>Gets the kind of budget that was exceeded.</summary>
        public SpdxParseLimitKind Kind { get; }
        /// <summary>Gets the configured inclusive maximum in units of <see cref="Kind"/>.</summary>
        public int Limit { get; }
        /// <summary>Gets the exact value or lower bound observed, which is greater than <see cref="Limit"/>.</summary>
        public int Observed { get; }
        /// <summary>Gets how to interpret <see cref="Observed"/>.</summary>
        public SpdxParseLimitMeasurement Measurement { get; }
        /// <summary>Gets the UTF-16 range in the original input, also exposed by the containing diagnostic.</summary>
        public SpdxSourceSpan Span { get; }
    }
}
