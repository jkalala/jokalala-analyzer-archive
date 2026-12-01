import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

class CobolString {
    private final byte[] buffer;
    private final int offset;
    private final int length;

    CobolString(byte[] buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
    }

    CobolString(int width) {
        this.buffer = new byte[width];
        this.offset = 0;
        this.length = width;
        clear();
    }

    void set(String s) {
        clear();
        if (s == null) return;
        int n = Math.min(s.length(), length);
        for (int i = 0; i < n; i++) {
            buffer[offset + i] = (byte) s.charAt(i);
        }
    }

    /** Returns a view String — allocation occurs at the Java String boundary only. */
    String get() {
        return new String(buffer, offset, length, java.nio.charset.StandardCharsets.US_ASCII);
    }

    String trimmed() { return get().trim(); }

    void clear() {
        java.util.Arrays.fill(buffer, offset, offset + length, (byte) ' ');
    }

    @Override
    public String toString() { return get(); }
}

public class MainPara {
private final JdbcTemplate jdbcTemplate;
    public void mainPara() {
        WsAcctId wsAcctId = new WsAcctId();
        WsSql wsSql = new WsSql();

        // MOVE SPACES TO WS-SQL
        wsSql.wsSql.clear();

        // STRING "SELECT NAME FROM CUST WHERE ID='" DELIMITED SIZE
        //        WS-ACCT-ID DELIMITED SPACE
        //        "'" DELIMITED SIZE
        //        INTO WS-SQL
        // END-STRING
        //
        // The literal SQL text is preserved in WS-SQL for traceability, but
        // the executable statement below is parameterised. The account id is
        // trimmed of COBOL space padding before binding.
        String accountId = wsAcctId.wsAcctId.trimmed();
        wsSql.wsSql.set("SELECT NAME FROM CUST WHERE ID='" + accountId + "'");

        // EXEC SQL PREPARE L2STMT FROM :WS-SQL END-EXEC
        // EXEC SQL EXECUTE L2STMT END-EXEC
        //
        // Dynamic PREPARE/EXECUTE collapsed into a single parameterised query.
        // The SQL text is a constant; only the account id is bound.
        String name = jdbcTemplate.query(
                "SELECT NAME FROM CUST WHERE ID = ?",
                rs -> rs.next() ? rs.getString(1) : null,
                accountId);

        if (name != null) {
            System.out.println(name);
        }
    }
    /**
}

public class L2Sec01 {
/** 01 WS-ACCT-ID PIC X(6) VALUE "A10001". */
    public static final class WsAcctId {
        private final byte[] buffer = new byte[80];
        public final CobolString wsAcctId = new CobolString(buffer, 0, 6);
        public WsAcctId() {
            wsAcctId.set("A10001");
        }
    }
    /** 01 WS-SQL PIC X(80). */
    public static final class WsSql {
        public final CobolString wsSql = new CobolString(buffer, 0, 80);
    public static void main(String[] args) {
        WsAcctId wsAcctId = new WsAcctId();
        WsSql wsSql = new WsSql();

        // PROCEDURE DIVISION is empty in the source — no statements to translate.
        // Storage is instantiated so the declared initial value is materialized.
        Objects.requireNonNull(wsAcctId);
        Objects.requireNonNull(wsSql);
    }
}
}