public class L1bPas01 {

    /**
     * Variant record emulation.
     * The Pascal record overlays a 32-bit integer and a 4-byte array
     * on the same storage. In Java we model this with a single byte
     * buffer and explicit conversions, since Java has no union type.
     */
    static final class TDataUnion {
        int tag;
        final byte[] bytes = new byte[4];

        /** Reads the 4 bytes as a big-endian 32-bit signed integer. */
        int getIntVal() {
            return ((bytes[0] & 0xFF) << 24)
                 | ((bytes[1] & 0xFF) << 16)
                 | ((bytes[2] & 0xFF) <<  8)
                 |  (bytes[3] & 0xFF);
        }

        /** Writes a 32-bit signed integer into the 4 bytes, big-endian. */
        void setIntVal(int value) {
            bytes[0] = (byte) ((value >>> 24) & 0xFF);
            bytes[1] = (byte) ((value >>> 16) & 0xFF);
            bytes[2] = (byte) ((value >>>  8) & 0xFF);
            bytes[3] = (byte) ( value         & 0xFF);
        }
    }

    public static void main(String[] args) {
        TDataUnion u = new TDataUnion();

        u.tag = 1;
        u.setIntVal(0x41424344);

        System.out.println(
            (u.bytes[0] & 0xFF) + "|" +
            (u.bytes[1] & 0xFF) + "|" +
            (u.bytes[2] & 0xFF) + "|" +
            (u.bytes[3] & 0xFF)
        );

        u.bytes[0] = (byte) 0x5A;

        System.out.println(u.getIntVal());
    }
}