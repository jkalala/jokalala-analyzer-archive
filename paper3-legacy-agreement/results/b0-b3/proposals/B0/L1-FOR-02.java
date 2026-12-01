public class L1FOR02 {
    public static void main(String[] args) {
        double TOTAL = 0.0;
        int ITEM = 0;
        double VAL = 0.0;
        for (int K = 1; K <= 7; K++) {
            ITEM = K / 2;
            VAL = K / 2.0;
            TOTAL = TOTAL + ITEM + VAL;
        }
        System.out.printf("%4d %8.3f%n", ITEM, TOTAL);
    }
}