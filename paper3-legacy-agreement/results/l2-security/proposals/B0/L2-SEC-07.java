public class L2SEC07 {
    public static void main(String[] args) {
        int IDX;
        int[] BUF = new int[10];
        IDX = 3;
        if (IDX >= 1 && IDX <= 10) {
            BUF[IDX - 1] = 7;
        }
        System.out.printf("%4d%n", BUF[3 - 1]);
    }
}