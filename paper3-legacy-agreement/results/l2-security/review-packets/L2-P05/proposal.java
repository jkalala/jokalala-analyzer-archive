import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L2Sec09 {
private String wsCode = "";
    private String wsName = "";
    /**
    private boolean isCodeAllowed() {
        String v = wsCode == null ? "" : wsCode.trim();
        return "YES".equals(v) || "Y".equals(v);
    }
    private static String fixedWidth(String value, int width) {
        String s = value == null ? "" : value;
        if (s.length() > width) {
            return s.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(s);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    public String getWsCode() {
        return wsCode;
    }
    public void setWsCode(String value) {
        this.wsCode = fixedWidth(value, 3);
    }
    public String getWsName() {
        return wsName;
    }
    public void setWsName(String value) {
        this.wsName = fixedWidth(value, 8);
    }
    public static void main(String[] args) {
        L2Sec09 program = new L2Sec09();

        // PROCEDURE DIVISION is empty in the source: no executable statements.
        // The program performs no DISPLAY, no computation, and no STOP RUN
        // beyond the implicit end of the procedure division.
        //
        // The 88-level condition is exposed via isCodeAllowed() for callers,
        // but the COBOL source never evaluates it.
        if (program.isCodeAllowed()) {
            // No COBOL action defined for this branch; retained only to show
            // the condition is reachable. Intentionally no output.
        }
    }
    /** WS-CODE: PIC X(3) DISPLAY. */
    /** WS-NAME: PIC X(8) DISPLAY. */
    /** MAIN-PARA. */
    public void mainPara() {
        if (isCodeAllowed()) {
            wsName = "ALLOWED";
        } else {
            wsName = "BLOCKED";
        }
        System.out.println("CODE|" + wsCode + "|LOOKUP|" + wsName);
    }
}