public final class L2Sec08 {

    private L2Sec08() {
    }

    public static String buildQuery(final String acctId) {
        return "SELECT NAME FROM CUST WHERE ID='" + acctId + "'";
    }

    public static void main(final String[] args) {
        System.out.println(buildQuery("A10001"));
    }
}