import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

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
/**
    public static final class WorkingStorage {
        private final byte[] buffer = new byte[11];
        public final CobolString wsCode = new CobolString(buffer, 0, 3);
        public final CobolString wsName = new CobolString(buffer, 3, 8);
        /** 88-level: CODE-ALLOWED on WS-CODE. */
        public boolean isCodeAllowed() {
            return "YES".equals(wsCode.get().trim());
        }
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // IF CODE-ALLOWED ... ELSE ... END-IF
        if (ws.isCodeAllowed()) {
            ws.wsName.set("ALLOWED");
        } else {
            ws.wsName.set("BLOCKED");
        }

        // DISPLAY "CODE|" WS-CODE "|LOOKUP|" WS-NAME
        System.out.println("CODE|" + ws.wsCode + "|LOOKUP|" + ws.wsName);
    }
}

public class L2Sec09 {
/**
    public static final class WsCode {
        private final byte[] buffer = new byte[8];
        public final CobolString wsCode = new CobolString(buffer, 0, 3);
        public WsCode() {
            wsCode.set("A01");
        }
        /** 88-level CODE-ALLOWED: VALUE "A01" "B02" "C03". */
        public boolean isCodeAllowed() {
            String v = wsCode.get();
            return "A01".equals(v) || "B02".equals(v) || "C03".equals(v);
        }
    }
    public static final class WsName {
        public final CobolString wsName = new CobolString(buffer, 0, 8);
    public static void main(String[] args) {
        WsCode wsCode = new WsCode();
        WsName wsName = new WsName();

        // PROCEDURE DIVISION is empty in the source program.
        // No executable statements to translate.
        // (Fields are declared and initialized per WORKING-STORAGE VALUE clauses.)
        Objects.requireNonNull(wsCode);
        Objects.requireNonNull(wsName);
    }
}
}