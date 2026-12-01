import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L2Sec02 {
private String wsFileName = spaces(16);
    private String wsCmd = spaces(40);
    public static void main(String[] args) {
        L2Sec02 program = new L2Sec02();
        program.run();
    }
    private void run() {
        // PROCEDURE DIVISION is empty in the source program.
        // No executable statements to translate.
    }
    public String getWsFileName() {
        return wsFileName;
    }
    /** MOVE to PIC X(16): truncate or right-pad with spaces to width 16. */
    public void setWsFileName(String value) {
        this.wsFileName = padRight(value, 16);
    }
    public String getWsCmd() {
        return wsCmd;
    }
    /** MOVE to PIC X(40): truncate or right-pad with spaces to width 40. */
    public void setWsCmd(String value) {
        wsCmd = padOrTruncate(value, 40);
    }
    private static String padOrTruncate(String value, int width) {
        String v = Objects.requireNonNullElse(value, "");
        if (v.length() >= width) {
            return v.substring(0, width);
        }
        return v + " ".repeat(width - v.length());
    }
    /** WS-FILE-NAME PIC X(16) — fixed-width, space-padded. */
    /** WS-CMD PIC X(40) — fixed-width, space-padded. */
    /** Injected service bean representing the external CALL "SYSTEM". */
    private final SystemService systemService;
    public void mainPara() {
        // MOVE SPACES TO WS-CMD
        wsCmd = spaces(40);

        // STRING "RUNJOB " DELIMITED SIZE
        //        WS-FILE-NAME DELIMITED SPACE
        //        INTO WS-CMD
        //   END-STRING
        //
        // COBOL STRING semantics:
        //  - "RUNJOB " DELIMITED SIZE contributes all 7 chars (including trailing space).
        //  - WS-FILE-NAME DELIMITED SPACE contributes chars up to (not including) the
        //    first space, i.e. the trimmed value.
        //  - INTO WS-CMD overwrites from the start; remaining bytes are left as-is
        //    (already spaces from the preceding MOVE SPACES).
        String literal = "RUNJOB ";
        String fileNameTrimmed = trimTrailingSpaces(wsFileName);
        String built = literal + fileNameTrimmed;
        wsCmd = padRight(built, 40);

        // CALL "SYSTEM" USING WS-CMD
        // Mapped to an injected service bean. The full 40-char fixed-width
        // WS-CMD value is passed, matching COBOL BY REFERENCE semantics.
        systemService.call(wsCmd);
    }
    /**
    private static String spaces(int width) {
        StringBuilder sb = new StringBuilder(width);
        for (int i = 0; i < width; i++) {
            sb.append(' ');
        }
        return sb.toString();
    }
    /** Truncate to width and right-pad with spaces (PIC X(n) semantics). */
    private static String padRight(String value, int width) {
        String v = value == null ? "" : value;
        if (v.length() > width) {
            return v.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(width);
        sb.append(v);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    /** Remove trailing spaces (COBOL DELIMITED SPACE on a PIC X field). */
    private static String trimTrailingSpaces(String value) {
        if (value == null) {
            return "";
        }
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == ' ') {
            end--;
        }
        return value.substring(0, end);
    }
    public interface SystemService {
        void call(String command);
    }
}