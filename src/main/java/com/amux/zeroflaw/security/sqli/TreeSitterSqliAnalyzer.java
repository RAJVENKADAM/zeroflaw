package com.amux.zeroflaw.security.sqli;

import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SecurityEngine;
import com.amux.zeroflaw.security.SupportedLanguage;
import org.springframework.stereotype.Component;
import org.treesitter.*;

import java.nio.charset.StandardCharsets;
import java.util.*;

@Component
public class TreeSitterSqliAnalyzer implements SecurityEngine {
    private static final Set<String> SQL_SINKS = Set.of(
            "executequery", "execute", "createnativequery", "db.query",
            "cursor.execute", "mysqli_query", "executereader", "exec",
            "query", "raw", "executesql", "queryrow", "querycontext"
    );

    @Override
    public String engineId() {
        return "SQLI_GUARD";
    }

    @Override
    public String displayName() {
        return "SQL Injection Guard";
    }

    @Override
    public Set<SupportedLanguage> supportedLanguages() {
        return Set.of(SupportedLanguage.JAVA, SupportedLanguage.PYTHON,
                SupportedLanguage.JAVASCRIPT, SupportedLanguage.TYPESCRIPT,
                SupportedLanguage.PHP, SupportedLanguage.CSHARP, SupportedLanguage.GO);
    }

    @Override
    public List<RawFinding> analyze(String sourceCode, SupportedLanguage language) {
        if (sourceCode == null || sourceCode.isEmpty()
                || !supportedLanguages().contains(language)) {
            return List.of();
        }

        TSLanguage grammar = grammarFor(language);
        if (grammar == null) {
            return List.of();
        }

        boolean addPhpOpenTag = language == SupportedLanguage.PHP
                && !sourceCode.contains("<?");
        String parsedSource = addPhpOpenTag ? "<?php\n" + sourceCode : sourceCode;
        int lineOffset = addPhpOpenTag ? 1 : 0;
        TSParser parser = new TSParser();
        if (!parser.setLanguage(grammar)) {
            throw new IllegalStateException("Unable to initialize the Tree-sitter grammar for " + language);
        }

        TSTree tree = parser.parseString(null, parsedSource);
        if (tree == null) return List.of();

        Set<String> unsafeIdentifiers = collectUnsafeIdentifiers(
                tree.getRootNode(), parsedSource, language);
        Map<String, RawFinding> tightestByLineAndSink = new LinkedHashMap<>();
        walk(tree.getRootNode(), parsedSource, language, unsafeIdentifiers,
                lineOffset, tightestByLineAndSink);

        return tightestByLineAndSink.values().stream().toList();
    }

    private TSLanguage grammarFor(SupportedLanguage language) {
        return switch (language) {
            case JAVA -> new TreeSitterJava();
            case PYTHON -> new TreeSitterPython();
            case JAVASCRIPT -> new TreeSitterJavascript();
            case TYPESCRIPT -> new TreeSitterTypescript();
            case PHP -> new TreeSitterPhp();
            case CSHARP -> new TreeSitterCSharp();
            case GO -> new TreeSitterGo();
            default -> null;
        };
    }

    private void walk(TSNode node, String source, SupportedLanguage language,
                      Set<String> unsafeIdentifiers,
                      int lineOffset,
                      Map<String, RawFinding> tightestByLineAndSink) {
        if (node.isNull()) {
            return;
        }

        String expression = substring(source, node.getStartByte(), node.getEndByte()).strip();
        if (isLeafCallNode(node.getType()) && isSinkExpression(expression)
                && containsUnsafeArgument(node, source, language, unsafeIdentifiers)) {
            String sink = sinkName(expression);
            int line = node.getStartPoint().getRow() + 1 - lineOffset;
            int column = node.getStartPoint().getColumn() + 1;
            String vulnerableExpression = extractCallExpression(node, source);

            String key = line + "|" + sink;
            RawFinding candidate = new RawFinding(
                    engineId(), language, line, column, sink,
                    vulnerableExpression, "SQLI-001");
            RawFinding existing = tightestByLineAndSink.get(key);
            if (existing == null || vulnerableExpression.length() < existing.vulnerableExpression().length()) {
                tightestByLineAndSink.put(key, candidate);
            }
        }

        for (int i = 0; i < node.getNamedChildCount(); i++) {
            walk(node.getNamedChild(i), source, language,
                    unsafeIdentifiers, lineOffset, tightestByLineAndSink);
        }
    }

    private boolean isLeafCallNode(String type) {
        String lower = type.toLowerCase(Locale.ROOT);
        return lower.equals("call_expression")
                || lower.equals("method_invocation")
                || lower.equals("invocation_expression")
                || lower.equals("function_call_expression")
                || lower.equals("method_call_expression")
                || lower.equals("call")
                || lower.contains("invocation");
    }

    private boolean isSinkExpression(String expression) {
        String lower = expression.toLowerCase(Locale.ROOT);
        return lower.contains("(") && SQL_SINKS.stream().anyMatch(lower::contains);
    }

    private boolean containsUnsafeArgument(TSNode call, String source,
                                           SupportedLanguage language,
                                           Set<String> unsafeIdentifiers) {
        String query = firstArgumentText(call, source);
        if (query.isEmpty() || (!looksLikeSql(query)
                && !containsUnsafeIdentifier(query, unsafeIdentifiers))) return false;
        if (hasParameterPlaceholder(query) && !looksUnsafe(query, language)
                && !containsUnsafeIdentifier(query, unsafeIdentifiers)) {
            return false;
        }
        return looksUnsafe(query, language)
                || containsUnsafeIdentifier(query, unsafeIdentifiers)
                || containsUntrustedSource(query, language);
    }

    private String extractCallExpression(TSNode call, String source) {
        return substring(source, call.getStartByte(), call.getEndByte()).strip();
    }

    private String firstArgumentText(TSNode call, String source) {
        String callText = substring(source, call.getStartByte(), call.getEndByte());
        int queryIndex = callText.toLowerCase(Locale.ROOT).contains("mysqli_query(") ? 1 : 0;
        TSNode arguments = call.getChildByFieldName("arguments");
        if (arguments != null && !arguments.isNull()) {
            if (arguments.getNamedChildCount() > queryIndex) {
                TSNode queryArgument = arguments.getNamedChild(queryIndex);
                return substring(source, queryArgument.getStartByte(), queryArgument.getEndByte()).strip();
            }
        }

        int open = callText.indexOf('(');
        int close = callText.lastIndexOf(')');
        if (open >= 0 && close > open) {
            String argumentsText = callText.substring(open + 1, close);
            String[] argumentsTextParts = argumentsText.split(",", queryIndex + 2);
            return argumentsTextParts.length > queryIndex
                    ? argumentsTextParts[queryIndex].strip() : "";
        }
        return "";
    }

    private String sinkName(String expression) {
        String lower = expression.toLowerCase(Locale.ROOT);
        for (String sink : SQL_SINKS) {
            if (lower.contains(sink)) {
                return sink;
            }
        }
        return "sql-sink";
    }

    private Set<String> collectUnsafeIdentifiers(TSNode root, String source,
                                                  SupportedLanguage language) {
        Map<String, String> assignments = new LinkedHashMap<>();
        collectAssignments(root, source, language, assignments);
        Set<String> tainted = new LinkedHashSet<>();
        Set<String> sqlValues = new LinkedHashSet<>();
        boolean changed;
        do {
            changed = false;
            for (Map.Entry<String, String> assignment : assignments.entrySet()) {
                String rhs = assignment.getValue();
                if ((containsUntrustedSource(rhs, language) || containsUnsafeIdentifier(rhs, tainted))
                        && tainted.add(assignment.getKey())) {
                    changed = true;
                }
                if ((looksLikeSql(rhs) || containsUnsafeIdentifier(rhs, sqlValues))
                        && sqlValues.add(assignment.getKey())) {
                    changed = true;
                }
            }
        } while (changed);

        Set<String> unsafe = new LinkedHashSet<>(tainted);
        do {
            changed = false;
            for (Map.Entry<String, String> assignment : assignments.entrySet()) {
                String identifier = assignment.getKey();
                String rhs = assignment.getValue();
                if (sqlValues.contains(identifier)
                        && (looksUnsafe(rhs, language)
                        || containsUnsafeIdentifier(rhs, tainted)
                        || containsUnsafeIdentifier(rhs, unsafe))
                        && unsafe.add(identifier)) {
                    changed = true;
                }
            }
        } while (changed);
        return unsafe;
    }

    private void collectAssignments(TSNode node, String source, SupportedLanguage language,
                                    Map<String, String> assignments) {
        if (node.isNull()) return;
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.contains("declarator") || type.contains("assignment")
                || type.equals("short_var_declaration")) {
            String text = substring(source, node.getStartByte(), node.getEndByte());
            int equals = text.indexOf('=');
            if (equals > 0 && (equals + 1 == text.length()
                    || (text.charAt(equals + 1) != '=' && text.charAt(equals + 1) != '>'))) {
                String identifier = extractIdentifier(text.substring(0, equals), language);
                if (identifier != null) {
                    assignments.put(identifier, text.substring(equals + 1).strip());
                }
            }
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            collectAssignments(node.getNamedChild(i), source, language, assignments);
        }
    }

    private String extractIdentifier(String lhs, SupportedLanguage language) {
        String text = lhs.strip();
        text = switch (language) {
            case JAVA -> text.replaceFirst("^String\\s+", "");
            case CSHARP -> text.replaceFirst("^var\\s+", "");
            case JAVASCRIPT, TYPESCRIPT -> text.replaceFirst("^const\\s+", "")
                    .replaceFirst("^let\\s+", "").replaceFirst("^var\\s+", "");
            case PHP -> text.replaceFirst("^\\$", "");
            default -> text;
        };
        int colon = text.indexOf(':');
        if (colon >= 0) {
            text = text.substring(0, colon);
        }
        text = text.strip();
        if (text.contains(" ")) {
            text = text.substring(text.lastIndexOf(' ') + 1);
        }
        return text.matches("[A-Za-z_$][A-Za-z0-9_$]*") ? text : null;
    }

    private boolean looksUnsafe(String rhs, SupportedLanguage language) {
        String text = rhs.strip();
        return switch (language) {
            case JAVA, CSHARP, JAVASCRIPT, TYPESCRIPT, GO ->
                    text.contains("+") || text.contains("${") || text.contains("$\"")
                            || text.toLowerCase(Locale.ROOT).contains("string.format(")
                            || text.contains("fmt.Sprintf(");
            case PYTHON ->
                    text.contains("f\"") || text.contains("f'")
                            || text.contains(".format(")
                            || text.matches("(?s).*(['\"][^'\"]*['\"])\\s*%\\s*(\\w+|\\().*");
            case PHP ->
                    text.contains(".") || text.contains("${");
            default -> false;
        };
    }

    private boolean looksLikeSql(String expression) {
        return expression.matches("(?is).*\\b(select|insert|update|delete|replace|with)\\b.*");
    }

    private boolean hasParameterPlaceholder(String expression) {
        return expression.matches("(?is).*([?]|\\$[1-9][0-9]*|[@:][a-z_][a-z0-9_]*|%s).*");
    }

    private boolean containsUnsafeIdentifier(String expression, Set<String> identifiers) {
        for (String identifier : identifiers) {
            if (expression.matches("(?s).*\\b" + java.util.regex.Pattern.quote(identifier)
                    + "\\b.*")) {
                return true;
            }
        }
        return false;
    }

    private boolean containsUntrustedSource(String expression, SupportedLanguage language) {
        String lower = expression.toLowerCase(Locale.ROOT);
        return switch (language) {
            case JAVA -> lower.contains("getparameter(") || lower.contains("getquerystring(")
                    || lower.contains("getheader(");
            case CSHARP -> lower.contains("request.query") || lower.contains("request.form")
                    || lower.contains("request.params");
            case JAVASCRIPT, TYPESCRIPT -> lower.contains(".query.") || lower.contains(".params.")
                    || lower.contains(".body.") || lower.contains("searchparams(");
            case PYTHON -> lower.contains("request.args") || lower.contains("request.form")
                    || lower.contains("request.get(") || lower.contains("input(");
            case PHP -> lower.contains("$_get") || lower.contains("$_post")
                    || lower.contains("$_request");
            case GO -> lower.contains(".formvalue(") || lower.contains(".postform")
                    || lower.contains(".url.query(");
            default -> false;
        };
    }

    private String substring(String source, int startByte, int endByte) {
        byte[] bytes = source.getBytes(StandardCharsets.UTF_8);
        int safeStart = Math.max(0, Math.min(startByte, bytes.length));
        int safeEnd = Math.max(safeStart, Math.min(endByte, bytes.length));
        return new String(bytes, safeStart, safeEnd - safeStart, StandardCharsets.UTF_8);
    }
}
