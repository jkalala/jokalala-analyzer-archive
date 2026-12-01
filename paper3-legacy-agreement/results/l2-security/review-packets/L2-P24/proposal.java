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
    public static final class WsKeyPlaceholder {
        private final byte[] buffer = new byte[20];
        public final CobolString wsKeyPlaceholder = new CobolString(buffer, 0, 20);
    }
    public static void main(String[] args) {
        System.out.println("KEY-PRESENT|20");
    }
}

public class L2Sec05 {
/**
    public static final class WsKeyPlaceholder {
        private final byte[] buffer = new byte[20];
        public final CobolString wsKeyPlaceholder = new CobolString(buffer, 0, 20);
        public WsKeyPlaceholder() {
            // VALUE clause: "[REDACTED-AWS-KEY]" (18 chars) right-padded to 20.
            wsKeyPlaceholder.set("[REDACTED-AWS-KEY]");
        }
    }
    public static void main(String[] args) {
        WsKeyPlaceholder wsKeyPlaceholder = new WsKeyPlaceholder();

        // PROCEDURE DIVISION is empty — no executable statements.
        // The VALUE clause initialization above is the only observable effect.
        // STOP RUN implicit at end of main.
        return;
    }
}