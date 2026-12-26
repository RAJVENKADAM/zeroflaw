package com.amux.zeroflaw.security.sqli;

import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SecurityEngine;
import com.amux.zeroflaw.security.SupportedLanguage;
import org.springframework.stereotype.Component;
import org.treesitter.*;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class TreeSitterSqliAnalyzer implements SecurityEngine {
    private static final Set<String> SQL_SINKS = Set.of(
            "executequery", "execute", "createnativequery", "mysqli_query",
            "executereader", "exec", "executesql", "query", "raw",
            "queryrow", "querycontext", "whereraw", "havingraw",
            "orderbyraw", "$queryrawunsafe", "$executerawunsafe");
    private static final Set<String> CALL_NODES = Set.of(
            "call", "call_expression", "function_call_expression",
            "method_call_expression", "method_invocation", "invocation_expression");
    private static final Set<String> FUNCTION_SCOPES = Set.of(
            "anonymous_function", "anonymous_method_expression", "arrow_function",
            "constructor_declaration", "conversion_operator_declaration",
            "function_declaration", "function_definition", "function_expression",
            "func_literal", "lambda", "lambda_expression", "local_function_statement",
            "method_declaration", "method_definition", "operator_declaration");
    private static final Set<String> TYPE_SCOPES = Set.of(
            "class_declaration", "class_definition", "enum_declaration",
            "interface_declaration", "object_declaration", "record_declaration",
            "struct_declaration", "trait_declaration");
    private static final Pattern SQL_WORD = Pattern.compile(
            "(?is)\\b(select|insert|update|delete|replace|with)\\b");
    private static final Pattern CALLEE_TERMINAL = Pattern.compile(
            "([A-Za-z_$][A-Za-z0-9_$]*)\\s*(?:<[^<>]*>)?$");
    private static final Pattern JAVA_USER_SOURCE = Pattern.compile(
            "(?i)\\b(getparameter|getquerystring|getheader)\\b");
    private static final Pattern WEB_REQUEST_SOURCE = Pattern.compile(
            "(?i)\\b(?:req|request)\\s*\\.\\s*(?:query|params|body|form|args|values)\\b");
    private static final Pattern PYTHON_REQUEST_SOURCE = Pattern.compile(
            "(?i)\\brequest\\s*\\.\\s*(?:args|form|values)\\b");
    private static final Pattern PHP_USER_SOURCE = Pattern.compile(
            "(?i)\\$_(?:GET|POST|REQUEST)\\b");
    private static final Pattern GO_USER_SOURCE = Pattern.compile(
            "(?i)\\.(?:formvalue\\s*\\(|postform\\b|url\\s*\\.\\s*query\\s*\\()");

    private enum VariableState {
        TAINTED,
        SANITIZED,
        SQL,
        UNSAFE_SQL
    }

    private record NodeKey(int startByte, int endByte, String type) {
    }

    private record Assignment(String name, TSNode expression,
                              TSNode taintExpression, boolean compound) {
    }

    private static final class Scope {
        private final Scope parent;
        private final Map<String, List<Assignment>> assignments = new LinkedHashMap<>();
        private final Set<String> tainted = new LinkedHashSet<>();
        private final Set<String> sanitized = new LinkedHashSet<>();
        private final Set<String> sqlValues = new LinkedHashSet<>();
        private final Set<String> unsafeSql = new LinkedHashSet<>();

        private Scope(Scope parent) {
            this.parent = parent;
        }
    }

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
        if (tree == null) {
            return List.of();
        }

        Scope rootScope = new Scope(null);
        Map<NodeKey, Scope> scopesByNode = new HashMap<>();
        List<Scope> scopes = new ArrayList<>();
        scopes.add(rootScope);
        collectScopesAndAssignments(tree.getRootNode(), parsedSource, language,
                rootScope, scopesByNode, scopes);
        resolveVariableStates(scopes, parsedSource, language);

        Map<String, RawFinding> tightestByLineAndSink = new LinkedHashMap<>();
        walk(tree.getRootNode(), parsedSource, language, rootScope, scopesByNode,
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

    private void collectScopesAndAssignments(TSNode node, String source,
                                            SupportedLanguage language, Scope parent,
                                            Map<NodeKey, Scope> scopesByNode,
                                            List<Scope> scopes) {
        if (node.isNull()) {
            return;
        }

        Scope scope = parent;
        if (isScopeBoundary(node.getType())) {
            scope = new Scope(parent);
            scopesByNode.put(nodeKey(node), scope);
            scopes.add(scope);
        }
        collectAssignment(node, source, scope);

        for (int i = 0; i < node.getNamedChildCount(); i++) {
            collectScopesAndAssignments(node.getNamedChild(i), source, language,
                    scope, scopesByNode, scopes);
        }
    }

    private boolean isScopeBoundary(String type) {
        String normalized = type.toLowerCase(Locale.ROOT);
        return FUNCTION_SCOPES.contains(normalized) || TYPE_SCOPES.contains(normalized);
    }

    private void collectAssignment(TSNode node, String source, Scope scope) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.equals("variable_declarator")) {
            TSNode name = childByField(node, "name");
            TSNode value = childByField(node, "value", "initializer", "init");
            if (value == null) {
                value = declarationValue(node, name);
            }
            if (name != null && value != null) {
                addAssignments(scope, targetNames(name, source),
                        new Assignment("", value, value, false));
            }
            return;
        }

        if (!Set.of("assignment", "assignment_expression",
                "augmented_assignment_expression", "short_var_declaration")
                .contains(type)) {
            return;
        }

        TSNode left = childByField(node, "left");
        TSNode right = childByField(node, "right");
        if (left == null || right == null) {
            return;
        }
        List<String> names = targetNames(left, source);
        if (names.isEmpty()) {
            return;
        }

        boolean compound = type.equals("augmented_assignment_expression");
        TSNode expression = compound ? node : right;
        addAssignments(scope, names, new Assignment("", expression, right, compound));
    }

    private TSNode declarationValue(TSNode declaration, TSNode name) {
        TSNode value = null;
        for (int i = 0; i < declaration.getNamedChildCount(); i++) {
            TSNode child = declaration.getNamedChild(i);
            if ((name != null && sameNode(child, name))
                    || isDeclarationType(child.getType())) {
                continue;
            }
            value = child;
        }
        return value;
    }

    private boolean isDeclarationType(String type) {
        String normalized = type.toLowerCase(Locale.ROOT);
        return normalized.equals("type_annotation")
                || normalized.endsWith("_type")
                || normalized.equals("predefined_type")
                || normalized.equals("generic_type");
    }

    private List<String> targetNames(TSNode target, String source) {
        List<TSNode> targets = new ArrayList<>();
        collectTargetNodes(target, targets);
        List<String> names = new ArrayList<>();
        for (TSNode node : targets) {
            String name = variableName(node, source);
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    private void collectTargetNodes(TSNode node, List<TSNode> targets) {
        if (node.isNull()) {
            return;
        }
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.equals("identifier") || type.equals("variable_name")) {
            targets.add(node);
            return;
        }
        if (!Set.of("expression_list", "tuple", "tuple_pattern",
                "list_pattern", "list_splat").contains(type)) {
            return;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            collectTargetNodes(node.getNamedChild(i), targets);
        }
    }

    private void addAssignments(Scope scope, List<String> names, Assignment assignment) {
        for (String name : names) {
            Assignment scoped = new Assignment(name, assignment.expression(),
                    assignment.taintExpression(), assignment.compound());
            scope.assignments.computeIfAbsent(name, ignored -> new ArrayList<>()).add(scoped);
        }
    }

    private void resolveVariableStates(List<Scope> scopes, String source,
                                       SupportedLanguage language) {
        boolean changed;
        do {
            changed = false;
            for (Scope scope : scopes) {
                for (Map.Entry<String, List<Assignment>> entry : scope.assignments.entrySet()) {
                    String name = entry.getKey();
                    boolean sanitizedAssignments = !entry.getValue().isEmpty()
                            && entry.getValue().stream().allMatch(assignment ->
                            isSanitizedAllowlistExpression(assignment.taintExpression(),
                                    scope, source, language)
                                    || containsVariableState(assignment.taintExpression(),
                                    scope, VariableState.SANITIZED, source));
                    if (sanitizedAssignments && scope.sanitized.add(name)) {
                        changed = true;
                    } else if (!sanitizedAssignments && scope.sanitized.remove(name)) {
                        changed = true;
                    }
                    for (Assignment assignment : entry.getValue()) {
                        TSNode taintValue = assignment.taintExpression();
                        if (!scope.sanitized.contains(name)
                                && (containsUntrustedSource(taintValue, source, language)
                                || containsVariableState(taintValue, scope, VariableState.TAINTED, source))
                                && scope.tainted.add(name)) {
                            changed = true;
                        }
                        if (!scope.sanitized.contains(name)
                                && containsVariableState(taintValue, scope, VariableState.SANITIZED, source)
                                && scope.sanitized.add(name)) {
                            changed = true;
                        }

                        TSNode sqlValue = assignment.expression();
                        if (isSqlExpression(sqlValue, scope, source)
                                && scope.sqlValues.add(name)) {
                            changed = true;
                        }
                        if (isSqlExpression(sqlValue, scope, source)
                                && (isDynamicSqlConstruction(sqlValue, scope, source, language)
                                || containsVariableState(sqlValue, scope, VariableState.TAINTED, source)
                                || containsVariableState(sqlValue, scope, VariableState.UNSAFE_SQL, source))
                                && !hasOnlySanitizedRuntimeValues(sqlValue, scope, source, language)
                                && scope.unsafeSql.add(name)) {
                            changed = true;
                        }
                    }
                }
            }
        } while (changed);
    }

    private void walk(TSNode node, String source, SupportedLanguage language,
                      Scope activeScope, Map<NodeKey, Scope> scopesByNode,
                      int lineOffset, Map<String, RawFinding> tightestByLineAndSink) {
        if (node.isNull()) {
            return;
        }

        Scope scope = scopesByNode.getOrDefault(nodeKey(node), activeScope);
        String sink = sinkName(node, source);
        if (sink != null && containsUnsafeArgument(node, source, language, scope)) {
            int line = node.getStartPoint().getRow() + 1 - lineOffset;
            int column = node.getStartPoint().getColumn() + 1;
            String vulnerableExpression = substring(source, node.getStartByte(), node.getEndByte()).strip();
            String key = line + "|" + sink;
            RawFinding candidate = new RawFinding(
                    engineId(), language, line, column, sink,
                    vulnerableExpression, "SQLI-001");
            RawFinding existing = tightestByLineAndSink.get(key);
            if (existing == null
                    || vulnerableExpression.length() < existing.vulnerableExpression().length()) {
                tightestByLineAndSink.put(key, candidate);
            }
        }

        for (int i = 0; i < node.getNamedChildCount(); i++) {
            walk(node.getNamedChild(i), source, language, scope, scopesByNode,
                    lineOffset, tightestByLineAndSink);
        }
    }

    private String sinkName(TSNode call, String source) {
        if (!CALL_NODES.contains(call.getType().toLowerCase(Locale.ROOT))) {
            return null;
        }
        String callee = calleeName(call, source);
        return callee != null && SQL_SINKS.contains(callee) ? callee : null;
    }

    private String calleeName(TSNode call, String source) {
        TSNode callee = childByField(call, "function", "name", "method", "target");
        if (callee == null) {
            TSNode arguments = argumentsNode(call);
            for (int i = 0; i < call.getNamedChildCount(); i++) {
                TSNode child = call.getNamedChild(i);
                if (arguments == null || !sameNode(child, arguments)) {
                    callee = child;
                    break;
                }
            }
        }
        if (callee == null) {
            return null;
        }

        TSNode name = childByField(callee, "property", "attribute", "field", "name", "method");
        if (name != null) {
            String identifier = variableName(name, source);
            if (identifier != null) {
                return identifier.toLowerCase(Locale.ROOT);
            }
        }

        String calleeText = substring(source, callee.getStartByte(), callee.getEndByte()).strip();
        Matcher matcher = CALLEE_TERMINAL.matcher(calleeText);
        return matcher.find() ? matcher.group(1).toLowerCase(Locale.ROOT) : null;
    }

    private boolean containsUnsafeArgument(TSNode call, String source,
                                           SupportedLanguage language, Scope scope) {
        TSNode arguments = argumentsNode(call);
        if (arguments == null) {
            return false;
        }
        int queryIndex = "mysqli_query".equals(calleeName(call, source)) ? 1 : 0;
        if (arguments.getNamedChildCount() <= queryIndex) {
            return false;
        }

        TSNode query = arguments.getNamedChild(queryIndex);
        boolean sqlValue = isSqlExpression(query, scope, source);
        boolean taintedValue = containsUntrustedSource(query, source, language)
                || containsVariableState(query, scope, VariableState.TAINTED, source);
        boolean dynamicTemplate = isDynamicSqlConstruction(query, scope, source, language)
                || containsVariableState(query, scope, VariableState.UNSAFE_SQL, source);
        if (!sqlValue && !taintedValue && !dynamicTemplate) {
            return false;
        }

        boolean hasBindArguments = arguments.getNamedChildCount() > queryIndex + 1;
        if (hasBindArguments && !dynamicTemplate && !taintedValue) {
            return false;
        }
        return dynamicTemplate || taintedValue;
    }

    private TSNode argumentsNode(TSNode call) {
        return childByField(call, "arguments", "argument_list");
    }

    private TSNode childByField(TSNode node, String... names) {
        for (String name : names) {
            TSNode child = node.getChildByFieldName(name);
            if (child != null && !child.isNull()) {
                return child;
            }
        }
        return null;
    }

    private boolean isSqlExpression(TSNode node, Scope scope, String source) {
        if (node.isNull()) {
            return false;
        }
        return looksLikeSql(substring(source, node.getStartByte(), node.getEndByte()))
                || containsSqlLiteral(node, source)
                || containsVariableState(node, scope, VariableState.SQL, source);
    }

    private boolean containsSqlLiteral(TSNode node, String source) {
        if (node.isNull()) {
            return false;
        }
        if (isStringNode(node.getType())
                && looksLikeSql(substring(source, node.getStartByte(), node.getEndByte()))) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (containsSqlLiteral(node.getNamedChild(i), source)) {
                return true;
            }
        }
        return false;
    }

    private boolean isDynamicSqlConstruction(TSNode node, Scope scope, String source,
                                             SupportedLanguage language) {
        if (node.isNull()) {
            return false;
        }

        String type = node.getType().toLowerCase(Locale.ROOT);
        if (isStringNode(type) && isInterpolatedString(node)
                && isSqlExpression(node, scope, source)) {
            return true;
        }

        if (isCallNode(type) && isDynamicFormatterCall(node, source, language, scope)) {
            return true;
        }

        TSNode operator = childByField(node, "operator");
        String operatorText = operator == null ? "" : substring(
                source, operator.getStartByte(), operator.getEndByte()).strip();
        if (type.equals("augmented_assignment_expression")
                && isConcatenationOperator(operatorText, language)) {
            TSNode right = childByField(node, "right");
            if (isSqlExpression(node, scope, source)
                    && hasUnsafeRuntimeExpression(right, scope, source, language)) {
                return true;
            }
        }

        if (type.equals("binary_expression") || type.equals("binary_operator")) {
            TSNode left = childByField(node, "left");
            TSNode right = childByField(node, "right");
            if (isConcatenationOperator(operatorText, language)
                    && isSqlExpression(node, scope, source)
                    && (hasUnsafeRuntimeExpression(left, scope, source, language)
                    || hasUnsafeRuntimeExpression(right, scope, source, language))) {
                return true;
            }
        }

        if (isCallNode(type) && (language == SupportedLanguage.JAVASCRIPT
                || language == SupportedLanguage.TYPESCRIPT)) {
            if ("concat".equals(calleeName(node, source))) {
                TSNode receiver = callReceiver(node);
                TSNode arguments = argumentsNode(node);
                if (receiver != null && isSqlExpression(receiver, scope, source)
                        && arguments != null
                        && hasUnsafeRuntimeExpression(arguments, scope, source, language)) {
                    return true;
                }
            }
        }

        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (isDynamicSqlConstruction(node.getNamedChild(i), scope, source, language)) {
                return true;
            }
        }
        return false;
    }

    private boolean isConcatenationOperator(String operator, SupportedLanguage language) {
        return switch (language) {
            case PHP -> operator.equals(".");
            case PYTHON -> operator.equals("+") || operator.equals("%");
            case JAVA, JAVASCRIPT, TYPESCRIPT, CSHARP, GO -> operator.equals("+");
            default -> false;
        };
    }

    private boolean isDynamicFormatterCall(TSNode call, String source,
                                           SupportedLanguage language, Scope scope) {
        String method = calleeName(call, source);
        TSNode arguments = argumentsNode(call);
        if (method == null || arguments == null) {
            return false;
        }

        if (language == SupportedLanguage.PYTHON && method.equals("format")) {
            TSNode callee = childByField(call, "function");
            TSNode receiver = callee == null ? null : childByField(callee, "object");
            if (receiver == null && callee != null && callee.getNamedChildCount() > 0) {
                receiver = callee.getNamedChild(0);
            }
            return receiver != null
                    && isSqlExpression(receiver, scope, source)
                    && hasRuntimeArgument(arguments, 0);
        }

        boolean formatter = switch (language) {
            case JAVA, CSHARP -> method.equals("format") || method.equals("formatted");
            case GO -> method.equals("sprintf");
            default -> false;
        };
        if (!formatter || arguments.getNamedChildCount() < 2) {
            return false;
        }

        TSNode template = arguments.getNamedChild(0);
        return isSqlExpression(template, scope, source)
                && hasRuntimeArgument(arguments, 1);
    }

    private boolean hasRuntimeArgument(TSNode arguments, int startIndex) {
        for (int i = startIndex; i < arguments.getNamedChildCount(); i++) {
            if (hasRuntimeExpression(arguments.getNamedChild(i))) {
                return true;
            }
        }
        return false;
    }

    private boolean isCallNode(String type) {
        return CALL_NODES.contains(type.toLowerCase(Locale.ROOT));
    }

    private TSNode callReceiver(TSNode call) {
        TSNode callee = childByField(call, "function", "name", "method", "target");
        if (callee == null) {
            return null;
        }
        TSNode receiver = childByField(callee, "object", "receiver");
        if (receiver != null) {
            return receiver;
        }
        return callee.getNamedChildCount() > 0 ? callee.getNamedChild(0) : null;
    }

    private boolean isStringNode(String type) {
        String normalized = type.toLowerCase(Locale.ROOT);
        return normalized.contains("string")
                || normalized.equals("encapsed_string")
                || normalized.equals("character_literal")
                || normalized.equals("char_literal");
    }

    private boolean isInterpolatedString(TSNode node) {
        return containsInterpolation(node, node.getType().toLowerCase(Locale.ROOT));
    }

    private boolean containsInterpolation(TSNode node, String stringType) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.contains("interpolation") || type.contains("substitution")) {
            return true;
        }
        if (stringType.equals("encapsed_string") && type.equals("variable_name")) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (containsInterpolation(node.getNamedChild(i), stringType)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasRuntimeExpression(TSNode node) {
        if (node.isNull()) {
            return false;
        }
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (isStringNode(type)) {
            return isInterpolatedString(node);
        }
        if (type.equals("identifier") || type.equals("variable_name")) {
            return true;
        }
        if (isLiteralNode(type)) {
            return false;
        }
        if (type.contains("interpolation") || type.contains("substitution")) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (hasRuntimeExpression(node.getNamedChild(i))) {
                return true;
            }
        }
        return false;
    }

    private boolean isLiteralNode(String type) {
        String normalized = type.toLowerCase(Locale.ROOT);
        return normalized.contains("number")
                || normalized.contains("integer")
                || normalized.contains("float")
                || normalized.contains("double")
                || normalized.contains("decimal")
                || normalized.contains("boolean")
                || normalized.contains("null")
                || normalized.equals("none")
                || normalized.equals("true")
                || normalized.equals("false")
                || normalized.contains("character_literal")
                || normalized.contains("char_literal");
    }

    private boolean containsUntrustedSource(TSNode node, String source,
                                           SupportedLanguage language) {
        return hasUntrustedSourceOutsideAllowlist(node, source, language, null);
    }

    private boolean hasUntrustedSourceOutsideAllowlist(TSNode node, String source,
                                                       SupportedLanguage language, Scope scope) {
        if (node.isNull()) {
            return false;
        }
        if (scope != null && isAllowlistedLookup(node, scope, source, language)) {
            return false;
        }
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (isStringNode(type) && !isInterpolatedString(node)) {
            return false;
        }

        String text = substring(source, node.getStartByte(), node.getEndByte());
        String lower = text.toLowerCase(Locale.ROOT);
        if (isUntrustedSourceNode(node, lower, text, language, source)) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (hasUntrustedSourceOutsideAllowlist(node.getNamedChild(i), source, language, scope)) {
                return true;
            }
        }
        return false;
    }

    private boolean isUntrustedSourceNode(TSNode node, String lower, String text,
                                          SupportedLanguage language, String source) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (language == SupportedLanguage.PHP && type.equals("variable_name")
                && PHP_USER_SOURCE.matcher(text).find()) {
            return true;
        }
        return (type.equals("member_expression") || type.equals("member_access_expression")
                || type.equals("attribute") || type.equals("selector_expression")
                || isCallNode(type))
                && sourceExpressionIsUntrusted(node, lower, language, source);
    }

    private boolean isSanitizedAllowlistExpression(TSNode node, Scope scope, String source,
                                                   SupportedLanguage language) {
        return containsAllowlistedLookup(node, scope, source, language)
                && !hasUntrustedSourceOutsideAllowlist(node, source, language, scope);
    }

    private boolean containsAllowlistedLookup(TSNode node, Scope scope, String source,
                                              SupportedLanguage language) {
        if (node.isNull()) {
            return false;
        }
        if (isAllowlistedLookup(node, scope, source, language)) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (containsAllowlistedLookup(node.getNamedChild(i), scope, source, language)) {
                return true;
            }
        }
        return false;
    }

    private boolean isAllowlistedLookup(TSNode node, Scope scope, String source,
                                        SupportedLanguage language) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        if ((language != SupportedLanguage.JAVASCRIPT && language != SupportedLanguage.TYPESCRIPT)
                || !type.equals("subscript_expression")) {
            return false;
        }
        TSNode object = childByField(node, "object");
        TSNode index = childByField(node, "index", "subscript");
        if (object == null || index == null) {
            if (node.getNamedChildCount() < 2) {
                return false;
            }
            object = node.getNamedChild(0);
            index = node.getNamedChild(1);
        }
        String objectName = variableName(object, source);
        return objectName != null
                && (containsUntrustedSource(index, source, language)
                || containsVariableState(index, scope, VariableState.TAINTED, source))
                && isStaticObject(objectName, scope, source);
    }

    private boolean isStaticObject(String name, Scope scope, String source) {
        for (Scope current = scope; current != null; current = current.parent) {
            List<Assignment> assignments = current.assignments.get(name);
            if (assignments == null) {
                continue;
            }
            return !assignments.isEmpty()
                    && assignments.stream().allMatch(assignment ->
                    isStaticObjectLiteral(assignment.expression(), source));
        }
        return false;
    }

    private boolean isStaticObjectLiteral(TSNode node, String source) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (!type.equals("object") && !type.equals("object_expression")) {
            return false;
        }
        if (node.getNamedChildCount() == 0) {
            return false;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            TSNode pair = node.getNamedChild(i);
            String pairType = pair.getType().toLowerCase(Locale.ROOT);
            if (!pairType.equals("pair")) {
                return false;
            }
            TSNode key = childByField(pair, "key");
            TSNode value = childByField(pair, "value");
            if (key == null || value == null
                    || !isStaticLiteral(key) || !isStaticLiteral(value)) {
                return false;
            }
        }
        return true;
    }

    private boolean isStaticLiteral(TSNode node) {
        String type = node.getType().toLowerCase(Locale.ROOT);
        return (isStringNode(type) && !isInterpolatedString(node))
                || isLiteralNode(type) || type.equals("property_identifier");
    }

    private boolean hasUnsafeRuntimeExpression(TSNode node, Scope scope, String source,
                                               SupportedLanguage language) {
        if (node.isNull() || isAllowlistedLookup(node, scope, source, language)) {
            return false;
        }
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.equals("identifier") || type.equals("variable_name")) {
            String name = variableName(node, source);
            return name == null || !hasState(name, scope, VariableState.SANITIZED);
        }
        if (isStringNode(type) && !isInterpolatedString(node) || isLiteralNode(type)) {
            return false;
        }
        if (isUntrustedSourceNode(node,
                substring(source, node.getStartByte(), node.getEndByte()).toLowerCase(Locale.ROOT),
                substring(source, node.getStartByte(), node.getEndByte()), language, source)) {
            return true;
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (hasUnsafeRuntimeExpression(node.getNamedChild(i), scope, source, language)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasOnlySanitizedRuntimeValues(TSNode node, Scope scope, String source,
                                                  SupportedLanguage language) {
        return containsAllowlistedLookup(node, scope, source, language)
                && !hasUnsafeRuntimeExpression(node, scope, source, language);
    }

    private boolean sourceExpressionIsUntrusted(TSNode node, String lower,
                                                SupportedLanguage language, String source) {
        return switch (language) {
            case JAVA -> isCallNode(node.getType())
                    && JAVA_USER_SOURCE.matcher(lower).find();
            case CSHARP -> WEB_REQUEST_SOURCE.matcher(lower).find();
            case JAVASCRIPT, TYPESCRIPT -> WEB_REQUEST_SOURCE.matcher(lower).find()
                    || (isCallNode(node.getType())
                    && lower.matches("(?s).*searchparams\\s*\\.\\s*get\\s*\\(.*"));
            case PYTHON -> PYTHON_REQUEST_SOURCE.matcher(lower).find()
                    || (isCallNode(node.getType())
                    && ("input".equals(calleeName(node, source))
                    || lower.matches("(?s).*request\\s*\\.\\s*get\\s*\\(.*")));
            case PHP -> PHP_USER_SOURCE.matcher(lower).find();
            case GO -> GO_USER_SOURCE.matcher(lower).find();
            default -> false;
        };
    }

    private boolean containsVariableState(TSNode node, Scope scope,
                                          VariableState state, String source) {
        if (node.isNull()) {
            return false;
        }
        String type = node.getType().toLowerCase(Locale.ROOT);
        if (type.equals("identifier") || type.equals("variable_name")) {
            String name = variableName(node, source);
            if (name != null && hasState(name, scope, state)) {
                return true;
            }
        }
        for (int i = 0; i < node.getNamedChildCount(); i++) {
            if (containsVariableState(node.getNamedChild(i), scope, state, source)) {
                return true;
            }
        }
        return false;
    }

    private boolean hasState(String name, Scope scope, VariableState state) {
        for (Scope current = scope; current != null; current = current.parent) {
            if (!current.assignments.containsKey(name)) {
                continue;
            }
            return switch (state) {
                case TAINTED -> current.tainted.contains(name);
                case SANITIZED -> current.sanitized.contains(name);
                case SQL -> current.sqlValues.contains(name);
                case UNSAFE_SQL -> current.unsafeSql.contains(name);
            };
        }
        return false;
    }

    private boolean looksLikeSql(String expression) {
        return SQL_WORD.matcher(expression).find();
    }

    private String variableName(TSNode node, String source) {
        String text = substring(source, node.getStartByte(), node.getEndByte()).strip();
        if (node.getType().equalsIgnoreCase("variable_name")) {
            text = text.replaceFirst("^\\$", "");
        }
        return text.matches("[A-Za-z_$][A-Za-z0-9_$]*") ? text : null;
    }

    private boolean sameNode(TSNode left, TSNode right) {
        return left.getStartByte() == right.getStartByte()
                && left.getEndByte() == right.getEndByte()
                && left.getType().equals(right.getType());
    }

    private NodeKey nodeKey(TSNode node) {
        return new NodeKey(node.getStartByte(), node.getEndByte(), node.getType());
    }

    private String substring(String source, int startByte, int endByte) {
        byte[] bytes = source.getBytes(StandardCharsets.UTF_8);
        int safeStart = Math.max(0, Math.min(startByte, bytes.length));
        int safeEnd = Math.max(safeStart, Math.min(endByte, bytes.length));
        return new String(bytes, safeStart, safeEnd - safeStart, StandardCharsets.UTF_8);
    }
}
