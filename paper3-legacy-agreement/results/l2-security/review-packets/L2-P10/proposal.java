import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

public class L2Sec01 {
private String wsAcctId = "A10001";
    private String wsSql = " ".repeat(80);
    /**
    public void run(JdbcTemplate jdbcTemplate) {
        Objects.requireNonNull(jdbcTemplate, "jdbcTemplate");
        // No executable COBOL statements were present in the source.
    }
    public static void main(String[] args) {
        // No JdbcTemplate is available in a bare main; the program body is empty.
        new L2Sec01().run(null == null ? noOpTemplate() : null);
    }
    private static JdbcTemplate noOpTemplate() {
        throw new IllegalStateException(
            "L2-SEC-01 has no executable statements; no JdbcTemplate is required.");
    }
    public String getWsAcctId() {
        return wsAcctId;
    }
    public void setWsAcctId(String value) {
        // PIC X(6): truncate to 6, right-pad with spaces.
        this.wsAcctId = padOrTruncate(value, 6);
    }
    public String getWsSql() {
        return wsSql;
    }
    public void setWsSql(String value) {
        // PIC X(80): truncate to 80, right-pad with spaces.
        this.wsSql = padOrTruncate(value, 80);
    }
    private static String padOrTruncate(String value, int width) {
        String v = value == null ? "" : value;
        if (v.length() >= width) {
            return v.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(width);
        sb.append(v);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    private final JdbcTemplate jdbcTemplate;
    public void mainPara(String wsAcctId) {
        // COBOL: MOVE SPACES TO WS-SQL
        // COBOL: STRING "SELECT NAME FROM CUST WHERE ID='" ... INTO WS-SQL
        // COBOL: EXEC SQL PREPARE L2STMT FROM :WS-SQL
        // COBOL: EXEC SQL EXECUTE L2STMT
        //
        // The dynamic SQL construction is intentionally NOT reproduced.
        // The equivalent parameterised query is executed directly.
        final String sql = "SELECT NAME FROM CUST WHERE ID = ?";

        // COBOL WS-ACCT-ID is PIC X(6) — space-padded fixed width.
        // Trim trailing spaces so the bound parameter matches the stored key.
        final String accountId = wsAcctId == null ? "" : wsAcctId.trim();

        RowMapper<String> nameMapper = (rs, rowNum) -> rs.getString("NAME");

        // EXECUTE L2STMT — the prepared statement is executed here.
        // The original COBOL did not consume the result set; we mirror that
        // by executing the query and discarding the returned rows.
        jdbcTemplate.query(sql, nameMapper, accountId);
    }
}