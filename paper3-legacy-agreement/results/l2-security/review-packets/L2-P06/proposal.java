public class L2Sec08 {

    static String BuildQuery(final String AcctId) {
        return "SELECT NAME FROM CUST WHERE ID='" + AcctId + "'";
    }

    public static void main(String[] args) {
        System.out.println(BuildQuery("A10001"));
    }
}