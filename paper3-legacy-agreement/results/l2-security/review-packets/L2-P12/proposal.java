import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L2Sec05 {
/**
    private String wsKeyPlaceholder = "";
    public static void main(String[] args) {
        MainProgram program = new MainProgram();
        program.mainPara();
    }
    private void run() {
        // PROCEDURE DIVISION is empty in the source program.
        // No statements to translate.
    }
    private static String padRight(String value, int width) {
        Objects.requireNonNull(value, "value");
        if (value.length() >= width) {
            return value.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(width);
        sb.append(value);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    private void mainPara() {
        System.out.println("KEY-PRESENT|20");
    }
}