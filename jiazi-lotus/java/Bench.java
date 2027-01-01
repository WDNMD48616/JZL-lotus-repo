import java.util.Arrays;
import java.util.Random;

/** JZL-512 Java 版性能基准（单线程，无 JMH；用于改动前后的量级对比）。 */
public final class Bench {
    public static void main(String[] args) throws Exception {
        int size = args.length > 0 ? Integer.parseInt(args[0]) : (1 << 20);
        int iters = args.length > 1 ? Integer.parseInt(args[1]) : 5;

        byte[] key = new byte[32];
        byte[] nonce = new byte[16];
        byte[] ad = new byte[0];
        byte[] msg = new byte[size];
        new Random(1).nextBytes(msg);

        // warmup
        for (int i = 0; i < 2; i++) {
            byte[] ct = Jzl512.aeadEncrypt(key, nonce, msg, ad);
            Jzl512.aeadDecrypt(key, nonce, ct, ad);
            Jzl512.hash256(msg);
        }

        long t0 = System.nanoTime();
        byte[] ct = null;
        for (int i = 0; i < iters; i++) ct = Jzl512.aeadEncrypt(key, nonce, msg, ad);
        long tEnc = System.nanoTime() - t0;

        t0 = System.nanoTime();
        byte[] pt = null;
        for (int i = 0; i < iters; i++) pt = Jzl512.aeadDecrypt(key, nonce, ct, ad);
        long tDec = System.nanoTime() - t0;
        if (!Arrays.equals(pt, msg)) throw new AssertionError("roundtrip failed");

        t0 = System.nanoTime();
        byte[] lastHash = null;
        for (int i = 0; i < iters; i++) lastHash = Jzl512.hash256(msg);
        long tHash = System.nanoTime() - t0;

        long[] state = new long[8];
        new Random(2).nextBytes(new byte[0]);
        for (int i = 0; i < 8; i++) state[i] = i + 1;
        for (int i = 0; i < 2000; i++) state = Jzl512.permute(state); // warmup
        int permIters = 20000;
        t0 = System.nanoTime();
        for (int i = 0; i < permIters; i++) state = Jzl512.permute(state);
        long tPerm = System.nanoTime() - t0;

        double mib = size / 1048576.0;
        System.out.printf("size=%d bytes, iters=%d, lastHash0=%02x, state0=%016x%n",
                size, iters, lastHash[0], state[0]);
        System.out.printf("AEAD encrypt: %.2f MiB/s%n", mib * iters / (tEnc / 1e9));
        System.out.printf("AEAD decrypt: %.2f MiB/s%n", mib * iters / (tDec / 1e9));
        System.out.printf("hash256:      %.2f MiB/s%n", mib * iters / (tHash / 1e9));
        System.out.printf("permute:      %.2f us/call%n", (tPerm / (double) permIters) / 1e3);
    }
}
