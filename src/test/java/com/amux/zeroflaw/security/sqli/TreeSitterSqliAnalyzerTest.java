package com.amux.zeroflaw.security.sqli;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.amux.zeroflaw.security.RawFinding;
import com.amux.zeroflaw.security.SupportedLanguage;

class TreeSitterSqliAnalyzerTest {
    private TreeSitterSqliAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        analyzer = new TreeSitterSqliAnalyzer();
    }

    static Stream<Arguments> vulnerableSnippets() {
        return Stream.of(
                Arguments.of(SupportedLanguage.JAVA, """
                        String q = "SELECT * FROM users WHERE name = '" + name + "'";
                        statement.executeQuery(q);
                        """),
                Arguments.of(SupportedLanguage.PYTHON, """
                        query = f"SELECT * FROM users WHERE name = '{name}'"
                        cursor.execute(query)
                        """),
                Arguments.of(SupportedLanguage.JAVASCRIPT, """
                        const query = `SELECT * FROM users WHERE id = ${id}`;
                        db.query(query);
                        """),
                Arguments.of(SupportedLanguage.TYPESCRIPT, """
                        const sql: string = "SELECT * FROM users WHERE id = " + id;
                        db.query(sql);
                        """),
                Arguments.of(SupportedLanguage.PHP, """
                        $sql = "SELECT * FROM users WHERE id = " . $id;
                        mysqli_query($db, $sql);
                        """),
                Arguments.of(SupportedLanguage.CSHARP, """
                        var sql = $"SELECT * FROM users WHERE id = {id}";
                        command.ExecuteReader(sql);
                        """),
                Arguments.of(SupportedLanguage.GO, """
                        query := "SELECT * FROM users WHERE id = " + id
                        db.Query(query)
                        """)
        );
    }

    @ParameterizedTest
    @MethodSource("vulnerableSnippets")
    void detectsUnsafeSqlInEachSupportedLanguage(SupportedLanguage language, String source) {
        List<RawFinding> findings = analyzer.analyze(source, language);

        assertThat(findings).as("one SQLI finding in %s", language).hasSize(1);
        assertThat(findings).allSatisfy(finding ->
                assertThat(finding.engineId()).isEqualTo("SQLI_GUARD"));
    }

    static Stream<Arguments> safeSnippets() {
        return Stream.of(
                Arguments.of(SupportedLanguage.JAVA, """
                        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
                        ps.setString(1, name);
                        ResultSet rs = ps.executeQuery();
                        """),
                Arguments.of(SupportedLanguage.PYTHON, """
                        cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
                        """),
                Arguments.of(SupportedLanguage.JAVASCRIPT, """
                        db.query("SELECT * FROM users WHERE id = ?", [id]);
                        """),
                Arguments.of(SupportedLanguage.TYPESCRIPT, """
                        const rows = await db.query("SELECT * FROM users WHERE id = $1", [id]);
                        """),
                Arguments.of(SupportedLanguage.PHP, """
                        $stmt = $db->prepare("SELECT * FROM users WHERE id = ?");
                        $stmt->execute([$id]);
                        """),
                Arguments.of(SupportedLanguage.CSHARP, """
                        var command = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);
                        command.Parameters.AddWithValue("@id", id);
                        command.ExecuteReader();
                        """),
                Arguments.of(SupportedLanguage.GO, """
                        rows, err := db.Query("SELECT * FROM users WHERE id = $1", id)
                        """)
        );
    }

    @ParameterizedTest
    @MethodSource("safeSnippets")
    void doesNotFlagParameterizedQueries(SupportedLanguage language, String source) {
        assertThat(analyzer.analyze(source, language))
                .as("false positive in %s", language)
                .isEmpty();
    }

    @Test
    void reportsUnsupportedLanguageWithoutParsing() {
        List<RawFinding> findings = analyzer.analyze(
                "SELECT * FROM users WHERE id = 1",
                SupportedLanguage.UNSUPPORTED_LANGUAGE
        );

        assertThat(findings).isEmpty();
        assertThat(SupportedLanguage.fromFileName("report.rb"))
                .isEqualTo(SupportedLanguage.UNSUPPORTED_LANGUAGE);
    }

    @Test
    void engineRegistryContainsSqlGuard() {
        var registry = new com.amux.zeroflaw.security.EngineRegistry(List.of(analyzer));

        assertThat(registry.get("SQLI_GUARD")).isPresent();
        assertThat(registry.all()).hasSize(1);
    }

    @Test
    void manualJavaSampleReturnsExactlyOneInnermostCallFinding() {
        String source = """
                public User login(Connection conn, String user, String pass) throws Exception {
                    String sql = "SELECT * FROM users WHERE username = '" + user + "' AND password = '" + pass + "'";
                    Statement stmt = conn.createStatement();
                    ResultSet rs = stmt.executeQuery(sql);
                    return null;
                }
                """;

        List<RawFinding> findings = analyzer.analyze(source, SupportedLanguage.JAVA);

        assertThat(findings).hasSize(1);
        assertThat(findings.getFirst().line()).isEqualTo(4);
        assertThat(findings.getFirst().vulnerableExpression()).isEqualTo("stmt.executeQuery(sql)");
    }

    @Test
    void ignoresSqlPlaceholdersWhenBoundValuesContainExpressions() {
        String source = """
                db.query("SELECT * FROM users WHERE id = $1 AND tenant = @tenant", [id + 1, tenant]);
                cursor.execute("SELECT * FROM users WHERE id = :user_id", {"user_id": user});
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).isEmpty();
    }

    @Test
    void ignoresUnrelatedDynamicValuesAndNonSqlQueryCalls() {
        String source = """
                const next = index + 1;
                db.query("SELECT * FROM users WHERE id = ?", [next + 1]);
                const label = prefix + suffix;
                logger.query(label);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).isEmpty();
    }

    @Test
    void tracksTaintedValuesAssignedBeforeTheSqlQuery() {
        String source = """
                const userId = req.params.id;
                const query = "SELECT * FROM users WHERE id = " + userId;
                db.query(query);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).hasSize(1);
    }

    @Test
    void detectsKnexRawMethodsAndUnsafePrismaRawCalls() {
        String source = """
                const sql = "SELECT * FROM users WHERE id = " + req.query.id;
                knex("users").whereRaw(sql);
                knex("users").havingRaw(sql);
                knex("users").orderByRaw(sql);
                knex.raw(sql);
                prisma.$queryRawUnsafe(sql);
                prisma.$executeRawUnsafe(sql);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT))
                .extracting(RawFinding::sink)
                .containsExactlyInAnyOrder(
                        "whereraw", "havingraw", "orderbyraw", "raw",
                        "$queryrawunsafe", "$executerawunsafe");
    }

    @Test
    void doesNotFlagPrismaTaggedTemplate() {
        String source = """
                prisma.$queryRaw`SELECT * FROM users WHERE id = ${req.query.id}`;
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).isEmpty();
    }

    @Test
    void detectsSqlBuiltWithStringConcat() {
        String source = """
                const sql = "DELETE FROM sessions WHERE token = '".concat(
                    req.headers.authorization, "'");
                db.query(sql);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).hasSize(1);
    }

    @Test
    void doesNotFlagStaticObjectAllowlistLookup() {
        String source = """
                const allowed = { name: 'full_name', date: 'created_at' };
                const col = allowed[req.query.sort] || 'id';
                const sql = "SELECT * FROM users ORDER BY " + col;
                db.query(sql);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).isEmpty();
    }

    @Test
    void doesNotTreatDynamicObjectValuesAsAnAllowlist() {
        String source = """
                const allowed = { name: req.query.column };
                const col = allowed[req.query.sort];
                const sql = "SELECT * FROM users ORDER BY " + col;
                db.query(sql);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVASCRIPT)).hasSize(1);
    }

    static Stream<Arguments> formattedSql() {
        return Stream.of(
                Arguments.of(SupportedLanguage.JAVA, """
                        String sql = String.format("SELECT * FROM users WHERE id = %s", id);
                        statement.executeQuery(sql);
                        """),
                Arguments.of(SupportedLanguage.PYTHON, """
                        query = "SELECT * FROM users WHERE id = %s" % user_id
                        cursor.execute(query)
                        """),
                Arguments.of(SupportedLanguage.GO, """
                        query := fmt.Sprintf("SELECT * FROM users WHERE id = %s", id)
                        db.Query(query)
                        """)
        );
    }

    @ParameterizedTest
    @MethodSource("formattedSql")
    void detectsDynamicStringFormattingInsideSql(SupportedLanguage language, String source) {
        assertThat(analyzer.analyze(source, language)).hasSize(1);
    }

    @Test
    void ignoresPureLiteralSqlConcatenation() {
        String source = """
                String sql = "SELECT * " + "FROM users";
                statement.executeQuery(sql);
                """;

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVA)).isEmpty();
    }

    @Test
    void recognizesBindArgumentsForPythonAndGo() {
        String python = """
                cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
                """;
        String go = """
                db.Query("SELECT * FROM users WHERE id = $1", id)
                """;

        assertThat(analyzer.analyze(python, SupportedLanguage.PYTHON)).isEmpty();
        assertThat(analyzer.analyze(go, SupportedLanguage.GO)).isEmpty();
    }

    @Test
    void scopesSameNamedSqlVariablesToTheirMethods() {
        String source = """
                class Repository {
                    void safeMethod(String userId) {
                        String sql = "SELECT * FROM users WHERE id = ?";
                        db.query(sql);
                    }

                    void unsafeMethod(String userId) {
                        String sql = "SELECT * FROM users WHERE id = " + userId;
                        db.query(sql);
                    }
                }
                """;

        List<RawFinding> findings = analyzer.analyze(source, SupportedLanguage.JAVA);

        assertThat(findings).hasSize(1);
        assertThat(findings.get(0).line()).isEqualTo(9);
    }

    @Test
    void doesNotMatchSinkNamesInsideWrapperArgumentsOrTextBlocks() {
        String source = "Stream.of(\"\"\"\n"
                + "    exec(\"SELECT * FROM users WHERE id = \" + userId);\n"
                + "    executeQuery(\"SELECT * FROM users\");\n"
                + "    \"\"\").toList();\n"
                + "log.info(\"db.query(userInput)\");\n";

        assertThat(analyzer.analyze(source, SupportedLanguage.JAVA)).isEmpty();
    }
}
