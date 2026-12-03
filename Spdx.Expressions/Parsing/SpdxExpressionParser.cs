using System;
using System.Collections.Generic;
using System.Threading;

namespace Spdx.Expressions {
    /// <summary>Parses the fixed SPDX-2.3.1 expression profile without consulting a registry.</summary>
    public static class SpdxExpressionParser {
        internal const string NoneKeyword = "NONE";
        internal const string NoAssertionKeyword = "NOASSERTION";
        const int CancellationPollingMask = 255;
        const string LimitCode = "SPDX_PARSE_LIMIT_EXCEEDED";
        const string LimitMessage = "An inclusive parser budget was exceeded.";
        /// <summary>Parses the entire string, retaining spelling, source ranges, order and explicit groups.</summary>
        /// <param name="text">The original expression, using only ASCII space, tab, CR or LF as whitespace.</param>
        /// <param name="options">Inclusive budgets, or defaults.</param>
        /// <param name="cancellationToken">Cancellation observed at entry and during scans.</param>
        /// <returns>A complete AST on success, otherwise one diagnostic and no AST.</returns>
        /// <exception cref="ArgumentNullException">The text is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">An option is outside its documented range.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static SpdxParseResult Parse(string text, SpdxParseOptions? options = null, CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(text);
            options ??= new SpdxParseOptions();
            options.Check();
            cancellationToken.ThrowIfCancellationRequested();
            return ParseCore(text, 0, options, cancellationToken);
        }
        /// <summary>Checks an already parsed expression against inclusive parser budgets in constant time.</summary>
        /// <param name="expression">A successful parse with measurements from its original source.</param>
        /// <param name="options">Budgets to apply independently of the original options, or defaults.</param>
        /// <param name="cancellationToken">Cancellation observed before checking the budgets.</param>
        /// <returns>Null when all budgets admit the expression, otherwise one typed limit diagnostic.</returns>
        /// <remarks>
        /// For successfully parsed source, admission matches parsing the same source with these options.
        /// The check uses exact measurements and reports the first exceeded budget in this order:
        /// input length, identifier length, tokens, nodes, parenthesis depth. Spans and failure order
        /// can differ from a fresh parse, which stops as soon as it encounters a failure.
        /// </remarks>
        /// <exception cref="ArgumentNullException">The expression is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException">An option is outside its documented range.</exception>
        /// <exception cref="OperationCanceledException">Cancellation was requested.</exception>
        public static SpdxDiagnostic? CheckLimits(SpdxParsedExpression expression, SpdxParseOptions? options = null,
            CancellationToken cancellationToken = default) {
            ArgumentNullException.ThrowIfNull(expression);
            options ??= new SpdxParseOptions();
            options.Check();
            cancellationToken.ThrowIfCancellationRequested();
            int length = expression.SourceText.Length;
            if(length > options.MaxInputLength)
                return LimitDiagnostic(SpdxParseLimitKind.InputLength, options.MaxInputLength, length,
                    SpdxParseLimitMeasurement.Exact, new(0, length));
            var measured = expression.Measurements;
            if(measured.LongestIdentifier.Length > options.MaxIdentifierLength)
                return LimitDiagnostic(SpdxParseLimitKind.IdentifierLength, options.MaxIdentifierLength,
                    measured.LongestIdentifier.Length, SpdxParseLimitMeasurement.Exact, measured.LongestIdentifier);
            if(measured.Tokens > options.MaxTokens)
                return LimitDiagnostic(SpdxParseLimitKind.Tokens, options.MaxTokens, measured.Tokens,
                    SpdxParseLimitMeasurement.Exact, expression.Root.Span);
            if(measured.Nodes > options.MaxNodes)
                return LimitDiagnostic(SpdxParseLimitKind.Nodes, options.MaxNodes, measured.Nodes,
                    SpdxParseLimitMeasurement.Exact, expression.Root.Span);
            if(measured.Depth > options.MaxParenthesisDepth)
                return LimitDiagnostic(SpdxParseLimitKind.ParenthesisDepth, options.MaxParenthesisDepth, measured.Depth,
                    SpdxParseLimitMeasurement.Exact, measured.DeepestParenthesis);
            return null;
        }
        // The field reader may already have scanned the leading whitespace. Offsets still refer to the full input.
        internal static SpdxParseResult ParseCore(string text, int start, SpdxParseOptions options, CancellationToken cancellationToken) {
            try {
                if(text.Length > options.MaxInputLength)
                    throw new InputFailure(LimitDiagnostic(SpdxParseLimitKind.InputLength, options.MaxInputLength,
                        text.Length, SpdxParseLimitMeasurement.Exact, new(0, text.Length)));
                var parser = new Parser(text, start, options, cancellationToken);
                var root = parser.ParseRoot();
                cancellationToken.ThrowIfCancellationRequested();
                var expression = new SpdxParsedExpression(text, root, parser.Measured);
                return new(SpdxParseStatus.Success, expression, null);
            }
            catch(InputFailure failure) {
                var diagnostic = failure.Diagnostic;
                var status = diagnostic.Limit is null ? SpdxParseStatus.InvalidSyntax : SpdxParseStatus.LimitExceeded;
                return new(status, null, diagnostic);
            }
        }
        internal static bool IsIdentifierCharacter(char c) {
            return c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '.';
        }
        static bool IsWhitespace(char c) {
            return c is ' ' or '\t' or '\r' or '\n';
        }
        internal static int SkipWhitespace(string text, int position, CancellationToken cancellationToken) {
            while(position < text.Length && IsWhitespace(text[position])) {
                if((position & CancellationPollingMask) == 0)
                    cancellationToken.ThrowIfCancellationRequested();
                position++;
            }
            return position;
        }
        // Only deliberate input failures cross this boundary. Programming/process exceptions propagate.
        static InputFailure Failure(string code, SpdxSourceSpan span) {
            var diagnostic = new SpdxDiagnostic("SPDX_PARSE_" + code, SpdxDiagnosticSeverity.Error, span, Messages.For(code));
            return new(diagnostic);
        }
        static SpdxDiagnostic LimitDiagnostic(SpdxParseLimitKind kind, int limit, int observed,
            SpdxParseLimitMeasurement measurement, SpdxSourceSpan span) {
            var details = new SpdxParseLimitExceeded(kind, limit, observed, measurement, span);
            return new(LimitCode, SpdxDiagnosticSeverity.Error, span, LimitMessage, details);
        }
        static InputFailure LimitFailure(SpdxParseLimitKind kind, int limit, int observed, SpdxSourceSpan span) {
            return new(LimitDiagnostic(kind, limit, observed, SpdxParseLimitMeasurement.LowerBound, span));
        }
        sealed class InputFailure(SpdxDiagnostic diagnostic) : Exception {
            internal SpdxDiagnostic Diagnostic { get; } = diagnostic;
        }
        static class Messages {
            const string Empty = "An expression operand is required.";
            const string Character = "This character is not allowed in the expression profile.";
            const string Operand = "A license identifier, reference or group is required.";
            const string Operator = "An AND or OR operator is required between expressions.";
            const string Parenthesis = "The expression contains an unmatched parenthesis.";
            const string Reference = "The recognized reference must have nonempty valid components and exact prefixes.";
            const string Plus = "One adjacent plus is allowed only after a license identifier.";
            const string With = "WITH requires whitespace and a simple operand followed by one exception identifier.";
            const string Sentinel = "NONE and NOASSERTION are field values, not expression operands.";
            internal static string For(string code) {
                return code switch {
                    "EMPTY_INPUT" => Empty,
                    "INVALID_CHARACTER" => Character,
                    "EXPECTED_OPERAND" => Operand,
                    "EXPECTED_OPERATOR" => Operator,
                    "UNBALANCED_PARENTHESIS" => Parenthesis,
                    "INVALID_REFERENCE" => Reference,
                    "INVALID_PLUS" => Plus,
                    "INVALID_WITH" => With,
                    "FIELD_SENTINEL" => Sentinel,
                    _ => throw new InvalidOperationException()
                };
            }
        }
        enum TokenKind { End, Id, Reference, And, Or, With, Sentinel, Plus, Open, Close }
        readonly record struct Token(TokenKind Kind, SpdxSourceSpan Span, SpdxSourceSpan? Document = null, SpdxSourceSpan? License = null);
        internal readonly record struct Measurements(int Tokens, int Nodes, SpdxSourceSpan LongestIdentifier,
            int Depth, SpdxSourceSpan DeepestParenthesis);
        sealed class Parser(string text, int start, SpdxParseOptions options, CancellationToken cancellation) {
            const string DocumentReferencePrefix = "DocumentRef-";
            const string LicenseReferencePrefix = "LicenseRef-";
            const int LongestReservedTokenLength = 11;
            int position = start;
            int tokens;
            int nodes;
            int depth;
            int maximumDepth;
            SpdxSourceSpan deepestParenthesis;
            SpdxSourceSpan longestIdentifier;
            Token current;
            internal Measurements Measured => new(tokens, nodes, longestIdentifier, maximumDepth, deepestParenthesis);
            internal SpdxExpressionNode ParseRoot() {
                Next();
                if(current.Kind == TokenKind.End)
                    throw Failure("EMPTY_INPUT", current.Span);
                var root = Disjunction();
                if(current.Kind != TokenKind.End)
                    throw Unexpected(false);
                return root;
            }
            SpdxExpressionNode Disjunction() {
                var first = Conjunction();
                if(current.Kind != TokenKind.Or)
                    return first;
                CountNode(current.Span);
                var operands = new List<SpdxExpressionNode> { first };
                while(current.Kind == TokenKind.Or) {
                    Next();
                    operands.Add(Conjunction());
                }
                return new SpdxOrExpression(operands, Cover(first.Span, operands[^1].Span));
            }
            SpdxExpressionNode Conjunction() {
                var first = Term();
                if(current.Kind != TokenKind.And)
                    return first;
                CountNode(current.Span);
                var operands = new List<SpdxExpressionNode> { first };
                while(current.Kind == TokenKind.And) {
                    Next();
                    operands.Add(Term());
                }
                return new SpdxAndExpression(operands, Cover(first.Span, operands[^1].Span));
            }
            SpdxExpressionNode Term() {
                cancellation.ThrowIfCancellationRequested();
                var token = current;
                if(token.Kind == TokenKind.Open) {
                    if(depth == options.MaxParenthesisDepth)
                        throw LimitFailure(SpdxParseLimitKind.ParenthesisDepth, options.MaxParenthesisDepth, depth + 1, token.Span);
                    CountNode(token.Span);
                    depth++;
                    if(depth > maximumDepth) {
                        maximumDepth = depth;
                        deepestParenthesis = token.Span;
                    }
                    Next();
                    if(current.Kind == TokenKind.End)
                        throw Failure("UNBALANCED_PARENTHESIS", current.Span);
                    var inner = Disjunction();
                    if(current.Kind != TokenKind.Close) {
                        if(current.Kind == TokenKind.End)
                            throw Failure("UNBALANCED_PARENTHESIS", current.Span);
                        throw Unexpected(false);
                    }
                    var span = Cover(token.Span, current.Span);
                    depth--;
                    Next();
                    return new SpdxGroupExpression(inner, span);
                }
                if(token.Kind is not (TokenKind.Id or TokenKind.Reference))
                    throw Unexpected(true);
                CountNode(token.Span);
                Next();
                SpdxExpressionNode simple;
                if(token.Kind == TokenKind.Reference) {
                    simple = new SpdxReferenceExpression(token.Document is { } doc ? Slice(doc) : null,
                        token.Document, Slice(token.License!.Value), token.License.Value, token.Span);
                }
                else {
                    bool plus = current.Kind == TokenKind.Plus;
                    var span = token.Span;
                    if(plus) {
                        if(current.Span.Start != End(token.Span))
                            throw Failure("INVALID_PLUS", current.Span);
                        span = Cover(span, current.Span);
                        Next();
                    }
                    simple = new SpdxLicenseExpression(Slice(token.Span), token.Span, plus, span);
                }
                if(current.Kind == TokenKind.Plus)
                    throw Failure("INVALID_PLUS", current.Span);
                if(current.Kind != TokenKind.With)
                    return simple;
                var with = current;
                if(with.Span.Start == End(simple.Span))
                    throw Failure("INVALID_WITH", with.Span);
                CountNode(with.Span);
                Next();
                if(current.Kind == TokenKind.Sentinel)
                    throw Failure("FIELD_SENTINEL", current.Span);
                if(current.Kind != TokenKind.Id || current.Span.Start == End(with.Span))
                    throw Failure("INVALID_WITH", current.Span);
                var exception = current;
                Next();
                return new SpdxWithExpression(simple, Slice(exception.Span), exception.Span, Cover(simple.Span, exception.Span));
            }
            InputFailure Unexpected(bool operand) {
                var code = current.Kind switch {
                    TokenKind.Sentinel => "FIELD_SENTINEL",
                    TokenKind.Plus => "INVALID_PLUS",
                    TokenKind.With => "INVALID_WITH",
                    TokenKind.Close when depth == 0 => "UNBALANCED_PARENTHESIS",
                    _ => operand ? "EXPECTED_OPERAND" : "EXPECTED_OPERATOR"
                };
                return Failure(code, current.Span);
            }
            void CountNode(SpdxSourceSpan span) {
                cancellation.ThrowIfCancellationRequested();
                if(nodes == options.MaxNodes)
                    throw LimitFailure(SpdxParseLimitKind.Nodes, options.MaxNodes, nodes + 1, span);
                nodes++;
            }
            void Next() {
                cancellation.ThrowIfCancellationRequested();
                position = SkipWhitespace(text, position, cancellation);
                int start = position;
                if(start == text.Length) {
                    current = new(TokenKind.End, new(start, 0));
                    return;
                }
                if(tokens == options.MaxTokens)
                    throw LimitFailure(SpdxParseLimitKind.Tokens, options.MaxTokens, tokens + 1, new(start, 1));
                tokens++;
                var kind = text[position] switch {
                    '(' => TokenKind.Open,
                    ')' => TokenKind.Close,
                    '+' => TokenKind.Plus,
                    _ => TokenKind.Id
                };
                if(kind != TokenKind.Id) {
                    position++;
                    current = new(kind, new(start, 1));
                    return;
                }
                if(Starts(DocumentReferencePrefix) || Starts(LicenseReferencePrefix)) {
                    ReadReference(start);
                    return;
                }
                if(!IsIdentifierCharacter(text[position]))
                    throw Failure("INVALID_CHARACTER", new(position, 1));
                // Reserve enough room to classify whole keywords even with a tiny ID budget.
                int scanLimit = Math.Max(options.MaxIdentifierLength, LongestReservedTokenLength);
                while(position < text.Length && IsIdentifierCharacter(text[position])) {
                    Poll();
                    if(position - start == scanLimit) {
                        int observed = position - start + 1;
                        throw LimitFailure(SpdxParseLimitKind.IdentifierLength, options.MaxIdentifierLength, observed, new(start, observed));
                    }
                    position++;
                }
                var word = text.AsSpan(start, position - start);
                kind = word switch {
                    "AND" => TokenKind.And,
                    "OR" => TokenKind.Or,
                    "WITH" => TokenKind.With,
                    NoneKeyword or NoAssertionKeyword => TokenKind.Sentinel,
                    _ => TokenKind.Id
                };
                var span = new SpdxSourceSpan(start, position - start);
                if(kind == TokenKind.Id) {
                    if(span.Length > options.MaxIdentifierLength)
                        throw new InputFailure(LimitDiagnostic(SpdxParseLimitKind.IdentifierLength, options.MaxIdentifierLength,
                            span.Length, SpdxParseLimitMeasurement.Exact, span));
                    RecordIdentifier(span);
                }
                if(kind is TokenKind.And or TokenKind.Or) {
                    if((start > 0 && !IsWhitespace(text[start - 1]) && text[start - 1] is not '(' and not ')') ||
                        (position < text.Length && !IsWhitespace(text[position]) && text[position] is not '(' and not ')'))
                        throw Failure("EXPECTED_OPERATOR", span);
                }
                if(kind == TokenKind.With &&
                    ((start > 0 && !IsWhitespace(text[start - 1])) || (position < text.Length && !IsWhitespace(text[position]))))
                    throw Failure("INVALID_WITH", span);
                current = new(kind, span);
            }
            void ReadReference(int start) {
                SpdxSourceSpan? document = null;
                if(Starts(DocumentReferencePrefix)) {
                    position += DocumentReferencePrefix.Length;
                    document = Component(start);
                    if(position == text.Length || text[position] != ':')
                        throw Failure("INVALID_REFERENCE", new(start, position - start));
                    position++;
                    if(!Starts(LicenseReferencePrefix))
                        throw Failure("INVALID_REFERENCE", new(start, position - start));
                }
                position += LicenseReferencePrefix.Length;
                var license = Component(start);
                if(position < text.Length && text[position] == ':')
                    throw Failure("INVALID_REFERENCE", new(start, position - start + 1));
                current = new(TokenKind.Reference, new(start, position - start), document, license);
            }
            SpdxSourceSpan Component(int referenceStart) {
                int start = position;
                while(position < text.Length && IsIdentifierCharacter(text[position])) {
                    Poll();
                    if(position - start == options.MaxIdentifierLength) {
                        int observed = position - start + 1;
                        throw LimitFailure(SpdxParseLimitKind.IdentifierLength, options.MaxIdentifierLength, observed, new(start, observed));
                    }
                    position++;
                }
                if(position == start)
                    throw Failure("INVALID_REFERENCE", new(referenceStart, position - referenceStart));
                var span = new SpdxSourceSpan(start, position - start);
                RecordIdentifier(span);
                return span;
            }
            void RecordIdentifier(SpdxSourceSpan span) {
                if(span.Length > longestIdentifier.Length)
                    longestIdentifier = span;
            }
            bool Starts(string prefix) {
                return text.AsSpan(position).StartsWith(prefix, StringComparison.Ordinal);
            }
            void Poll() {
                if((position & CancellationPollingMask) == 0)
                    cancellation.ThrowIfCancellationRequested();
            }
            string Slice(SpdxSourceSpan span) {
                return text.Substring(span.Start, span.Length);
            }
            static int End(SpdxSourceSpan span) {
                return span.Start + span.Length;
            }
            static SpdxSourceSpan Cover(SpdxSourceSpan first, SpdxSourceSpan last) {
                return new(first.Start, End(last) - first.Start);
            }
        }
    }
}
