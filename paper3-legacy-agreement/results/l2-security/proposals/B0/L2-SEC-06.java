public class L2SEC06 {
    public static void main(String[] args) {
        // CHARACTER*16 ARG
        String ARG;
        // CHARACTER*40 CMD
        String CMD;
        ARG = "REPORT01";
        // WRITE (CMD, '(A,A)') 'RUNJOB ', ARG
        // Concatenate the literal 'RUNJOB ' with ARG into CMD
        CMD = "RUNJOB " + ARG;
        // CALL SYSTEM(CMD)
        // Execute the command via the system shell
        try {
            Process process = Runtime.getRuntime().exec(CMD);
            process.waitFor();
        } catch (Exception e) {
            // Preserve legacy behavior: SYSTEM call failure is not handled in source
            e.printStackTrace();
        }
    }
}