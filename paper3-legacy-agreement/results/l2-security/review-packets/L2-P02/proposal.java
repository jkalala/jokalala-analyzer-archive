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
/** Service abstraction for the external CALL "SYSTEM" target. */
    public interface SystemCommandService {
    /**
        int execute(String command);
    }
    /** Simple holder so the paragraph can be invoked from main() or Spring. */
    private final SystemCommandService systemCommandService;
    public void mainPara(WsFileName wsFileName, WsCmd wsCmd) {
        Objects.requireNonNull(wsFileName, "wsFileName");
        Objects.requireNonNull(wsCmd, "wsCmd");

        // MOVE SPACES TO WS-CMD
        wsCmd.wsCmd.clear();

        // STRING "RUNJOB " DELIMITED SIZE
        //        WS-FILE-NAME DELIMITED SPACE
        //        INTO WS-CMD
        // END-STRING
        //
        // DELIMITED SIZE on the literal means the full 7 characters are
        // copied. DELIMITED SPACE on WS-FILE-NAME means trailing spaces are
        // stripped before concatenation. The result is left-justified and
        // space-padded to the WS-CMD width by CobolString.set().
        String literal = "RUNJOB ";
        String fileName = wsFileName.wsFileName.get();
        int end = fileName.length();
        while (end > 0 && fileName.charAt(end - 1) == ' ') {
            end--;
        }
        String trimmedFileName = fileName.substring(0, end);

        wsCmd.wsCmd.set(literal + trimmedFileName);

        // CALL "SYSTEM" USING WS-CMD
        // The full fixed-width WS-CMD buffer contents are passed, matching
        // COBOL's BY REFERENCE semantics for the 40-byte field.
        systemCommandService.execute(wsCmd.wsCmd.get());
    }
}

public class L2Sec02 {
/**
    public static final class WsFileName {
        private final byte[] buffer = new byte[40];
        public final CobolString wsFileName = new CobolString(buffer, 0, 16);
        public WsFileName() {
            // VALUE clause: "REPORT01.DAT" right-padded with spaces to width 16.
            wsFileName.set("REPORT01.DAT");
        }
    }
    public static final class WsCmd {
        public final CobolString wsCmd = new CobolString(buffer, 0, 40);
    public static void main(String[] args) {
        WsFileName wsFileName = new WsFileName();
        WsCmd wsCmd = new WsCmd();

        // PROCEDURE DIVISION is empty in the source program.
        // No statements to translate. Working-storage is initialized above
        // to mirror COBOL initialization semantics (VALUE clause + space fill).
        //
        // The following references keep the initialized fields observable
        // without altering program behavior; they are no-ops for an empty
        // PROCEDURE DIVISION and can be removed by the reviewer if desired.
        Objects.requireNonNull(wsFileName);
        Objects.requireNonNull(wsCmd);
    }
}
}