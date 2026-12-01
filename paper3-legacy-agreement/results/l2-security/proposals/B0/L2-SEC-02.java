import java.io.IOException;

/**
 * Translated from COBOL program L2-SEC-02.
 *
 * Original behavior:
 *   - Build a command string "RUNJOB " + WS-FILE-NAME (space-delimited trim)
 *   - Invoke the OS shell via CALL "SYSTEM"
 *   - Terminate
 */
public class L2Sec02 {

    // 01  WS-FILE-NAME      PIC X(16) VALUE "REPORT01.DAT".
    // COBOL PIC X(16) is a fixed-length field padded with spaces.
    private static final String WS_FILE_NAME = padRight("REPORT01.DAT", 16);

    // 01  WS-CMD            PIC X(40).
    private static final int WS_CMD_LENGTH = 40;

    public static void main(String[] args) {
        // MOVE SPACES TO WS-CMD
        String wsCmd = " ".repeat(WS_CMD_LENGTH);

        // STRING "RUNJOB " DELIMITED SIZE
        //        WS-FILE-NAME DELIMITED SPACE
        //        INTO WS-CMD
        //   END-STRING
        //
        // DELIMITED SIZE: the literal "RUNJOB " is copied in full (7 chars).
        // DELIMITED SPACE: WS-FILE-NAME is copied up to (but not including)
        // its first trailing space, i.e. trailing spaces are trimmed.
        String literal = "RUNJOB ";
        String fileNameTrimmed = trimTrailingSpaces(WS_FILE_NAME);
        String concatenated = literal + fileNameTrimmed;

        // STRING ... INTO WS-CMD: result is left-justified and space-padded
        // to the full length of WS-CMD (40 chars). If the concatenation
        // exceeds 40 chars, COBOL truncates on the right.
        if (concatenated.length() > WS_CMD_LENGTH) {
            concatenated = concatenated.substring(0, WS_CMD_LENGTH);
        }
        wsCmd = padRight(concatenated, WS_CMD_LENGTH);

        // CALL "SYSTEM" USING WS-CMD
        // The COBOL runtime passes the fixed-length buffer to the C library
        // system() call. Trailing spaces are harmless to the shell.
        try {
            Process process = new ProcessBuilder("/bin/sh", "-c", wsCmd)
                    .inheritIO()
                    .start();
            int exitCode = process.waitFor();
            // COBOL does not inspect the return code of CALL "SYSTEM";
            // we mirror that by not branching on exitCode.
            if (exitCode != 0) {
                // No COBOL-level handling existed; nothing to do.
            }
        } catch (IOException e) {
            // COBOL had no explicit error handling for CALL "SYSTEM".
            // Surface the failure on stderr without altering control flow.
            System.err.println("CALL \"SYSTEM\" failed: " + e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("CALL \"SYSTEM\" interrupted: " + e.getMessage());
        }

        // STOP RUN.
        // main() returning is the Java equivalent of STOP RUN.
    }

    /** Emulates COBOL PIC X(n) right-padding with spaces. */
    private static String padRight(String value, int length) {
        if (value.length() >= length) {
            return value.substring(0, length);
        }
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < length) {
            sb.append(' ');
        }
        return sb.toString();
    }

    /** Emulates COBOL DELIMITED SPACE: strip trailing spaces only. */
    private static String trimTrailingSpaces(String value) {
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == ' ') {
            end--;
        }
        return value.substring(0, end);
    }
}