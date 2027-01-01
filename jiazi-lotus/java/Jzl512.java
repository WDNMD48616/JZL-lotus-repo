import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * 甲子莲 JZL-512 v1.1 —— Java 参考实现（只依赖 JDK 标准库，需要 Java 17+）。
 *
 * <p>实现内容与 Python 参考实现 jzl.py v1.1 逐位一致：
 * <ul>
 *   <li>512 位置换 P（60 轮干支调度）与逆置换 P^-1；</li>
 *   <li>JZL-AEAD-256：ct || tag(16 字节)；</li>
 *   <li>JZL-HASH-256（32 字节）与 JZL-XOF；</li>
 *   <li>可选密钥承诺包装：aeadEncryptKc / aeadDecryptKc，ct || tag || kc(32)。</li>
 * </ul>
 *
 * <p>约定：字为 64 位有符号 long 的补码表示，加法/乘法溢出即模 2^64 运算；
 * 循环移位用 Long.rotateLeft/rotateRight；字与字节为小端序。
 *
 * <p>注意：本算法是自研研究型设计，未经独立密码分析，请勿用于保护真实数据。
 *
 * <p>命令行（十六进制输入输出）：
 * <pre>
 *   java Jzl512 selftest
 *   java Jzl512 aead-enc &lt;keyHex&gt; &lt;nonceHex&gt; &lt;adHex&gt; &lt;ptHex&gt;
 *   java Jzl512 aead-dec &lt;keyHex&gt; &lt;nonceHex&gt; &lt;adHex&gt; &lt;ctTagHex&gt;
 *   java Jzl512 kc-enc   &lt;keyHex&gt; &lt;nonceHex&gt; &lt;adHex&gt; &lt;ptHex&gt;
 *   java Jzl512 kc-dec   &lt;keyHex&gt; &lt;nonceHex&gt; &lt;adHex&gt; &lt;ctTagKcHex&gt;
 *   java Jzl512 hash &lt;msgHex&gt;
 *   java Jzl512 xof  &lt;msgHex&gt; &lt;outlen&gt;
 *   java Jzl512 perm &lt;stateHex64Bytes&gt;
 *   java Jzl512 perm-inv &lt;stateHex64Bytes&gt;
 * </pre>
 */
public final class Jzl512 {
    private Jzl512() {
    }

    public static final String VERSION = "1.1.0";
    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 16;
    public static final int TAG_BYTES = 16;
    public static final int RATE_BYTES = 32;
    public static final int KC_BYTES = 32;
    public static final int ROUNDS = 60;

    /** 认证标签或密钥承诺校验失败。 */
    public static class AuthenticationException extends Exception {
        private static final long serialVersionUID = 1L;

        public AuthenticationException(String message) {
            super(message);
        }
    }

    private static final long IV_AEAD_A = 0x4A5A4C2D41454144L; // "JZL-AEAD"
    private static final long IV_AEAD_B = 0x4A5A4C2D4D4F4445L; // "JZL-MODE"
    private static final long IV_HASH = 0x4A5A4C2D48415348L;   // "JZL-HASH"
    private static final long IV_XOF = 0x4A5A4C2D584F4631L;    // "JZL-XOF1"

    private static final int[] ROTA = new int[10];
    private static final int[] ROTB = new int[10];
    private static final long[] KMUL = new long[12];
    private static final long[] KINV = new long[12];
    private static final long[] RC = new long[ROUNDS];
    // 逐轮预计算调度，避免热循环里反复取模
    private static final int[] RA_R = new int[ROUNDS];
    private static final int[] RB_R = new int[ROUNDS];
    private static final long[] K_R = new long[ROUNDS];
    private static final long[] KINV_R = new long[ROUNDS];

    static {
        for (int i = 0; i < 10; i++) {
            ROTA[i] = 1 + (int) Long.remainderUnsigned(deriveConst("JZL-ROTA", i), 63L);
            ROTB[i] = 1 + (int) Long.remainderUnsigned(deriveConst("JZL-ROTB", i), 63L);
        }
        for (int i = 0; i < 12; i++) {
            KMUL[i] = deriveConst("JZL-BRANCH-MUL", i) | 1L;
            KINV[i] = inverseOdd(KMUL[i]);
        }
        for (int i = 0; i < ROUNDS; i++) {
            RC[i] = deriveConst("JZL-JIAZI-RC", i);
        }
        for (int r = 0; r < ROUNDS; r++) {
            RA_R[r] = ROTA[r % 10];
            RB_R[r] = ROTB[r % 10];
            K_R[r] = KMUL[r % 12];
            KINV_R[r] = KINV[r % 12];
        }
    }

    /** BE64( SHA-256(domain || (byte) index)[0:8] )，与 Python 的 _derive_const 一致。 */
    private static long deriveConst(String domain, int index) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.US_ASCII));
            md.update((byte) index);
            byte[] d = md.digest();
            long v = 0L;
            for (int i = 0; i < 8; i++) {
                v = (v << 8) | (d[i] & 0xFFL);
            }
            return v;
        } catch (NoSuchAlgorithmException e) {
            throw new AssertionError(e);
        }
    }

    /** 奇数 a 在模 2^64 下的乘法逆（Newton 迭代，从 mod 2 逐步加倍到 64 位）。 */
    private static long inverseOdd(long a) {
        long x = 1L;
        for (int i = 0; i < 6; i++) {
            x *= (2L - a * x);
        }
        return x;
    }

    // ------------------------------------------------------------------
    // 字节 / 字 转换（小端序）
    // ------------------------------------------------------------------
    private static long leLong(byte[] b, int off) {
        return ((long) (b[off] & 0xFF))
                | ((long) (b[off + 1] & 0xFF) << 8)
                | ((long) (b[off + 2] & 0xFF) << 16)
                | ((long) (b[off + 3] & 0xFF) << 24)
                | ((long) (b[off + 4] & 0xFF) << 32)
                | ((long) (b[off + 5] & 0xFF) << 40)
                | ((long) (b[off + 6] & 0xFF) << 48)
                | ((long) (b[off + 7] & 0xFF) << 56);
    }

    private static void putLeLong(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) (v >>> (8 * i));
        }
    }

    private static long[] leWords(byte[] data, int off) {
        long[] w = new long[4];
        for (int i = 0; i < 4; i++) {
            w[i] = leLong(data, off + 8 * i);
        }
        return w;
    }

    private static byte[] wordsToBytes(long[] w) {
        byte[] out = new byte[32];
        for (int i = 0; i < 4; i++) {
            putLeLong(out, 8 * i, w[i]);
        }
        return out;
    }

    private static void checkKeyNonce(byte[] key, byte[] nonce) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("key 必须为 32 字节（256 位）");
        }
        if (nonce == null || nonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("nonce 必须为 16 字节（128 位）");
        }
    }

    private static byte[] checkData(byte[] data, String name) {
        if (data == null) {
            throw new IllegalArgumentException(name + " 不能为 null");
        }
        return data;
    }

    // ------------------------------------------------------------------
    // 置换 P 及其逆
    // ------------------------------------------------------------------

    /** 甲子莲 JZL-512 置换 P（60 轮）的等价优化实现。输入长度必须为 8。 */
    public static long[] permute(long[] state) {
        if (state == null || state.length != 8) {
            throw new IllegalArgumentException("permute() 需要 8 个 64 位字");
        }
        long[] x = state.clone();
        permuteInPlace(x);
        return x;
    }

    /** 原地施加 P：AEAD/HASH/XOF 热路径使用，避免每块分配返回数组。 */
    private static void permuteInPlace(long[] x) {
        for (int r = 0; r < ROUNDS; r++) {
            int ra = RA_R[r];
            int rb = RB_R[r];
            long k = K_R[r];
            x[0] ^= RC[r];

            // 内外合瓣：(0,4) (1,5) (2,6) (3,7)，手工展开 4 对
            long a, b;
            a = x[0]; b = x[4]; a += b; b = Long.rotateLeft(b ^ a, ra) * k; a += b; x[0] = a; x[4] = b ^ Long.rotateLeft(a, 64 - ra);
            a = x[1]; b = x[5]; a += b; b = Long.rotateLeft(b ^ a, ra) * k; a += b; x[1] = a; x[5] = b ^ Long.rotateLeft(a, 64 - ra);
            a = x[2]; b = x[6]; a += b; b = Long.rotateLeft(b ^ a, ra) * k; a += b; x[2] = a; x[6] = b ^ Long.rotateLeft(a, 64 - ra);
            a = x[3]; b = x[7]; a += b; b = Long.rotateLeft(b ^ a, ra) * k; a += b; x[3] = a; x[7] = b ^ Long.rotateLeft(a, 64 - ra);

            // 环移一格： [x0,x1,...,x7] -> [x1,...,x7,x0]
            long first = x[0];
            x[0] = x[1]; x[1] = x[2]; x[2] = x[3]; x[3] = x[4];
            x[4] = x[5]; x[5] = x[6]; x[6] = x[7]; x[7] = first;

            // 毗邻合瓣：(0,1) (2,3) (4,5) (6,7)，手工展开
            a = x[0]; b = x[1]; a += b; b = Long.rotateLeft(b ^ a, rb) * k; a += b; x[0] = a; x[1] = b ^ Long.rotateLeft(a, 64 - rb);
            a = x[2]; b = x[3]; a += b; b = Long.rotateLeft(b ^ a, rb) * k; a += b; x[2] = a; x[3] = b ^ Long.rotateLeft(a, 64 - rb);
            a = x[4]; b = x[5]; a += b; b = Long.rotateLeft(b ^ a, rb) * k; a += b; x[4] = a; x[5] = b ^ Long.rotateLeft(a, 64 - rb);
            a = x[6]; b = x[7]; a += b; b = Long.rotateLeft(b ^ a, rb) * k; a += b; x[6] = a; x[7] = b ^ Long.rotateLeft(a, 64 - rb);
        }
    }

    /** P 的逆置换（按癸亥到甲子的逆序）。 */
    public static long[] invert(long[] state) {
        if (state == null || state.length != 8) {
            throw new IllegalArgumentException("invert() 需要 8 个 64 位字");
        }
        long[] x = state.clone();
        for (int r = ROUNDS - 1; r >= 0; r--) {
            int ra = ROTA[r % 10];
            int rb = ROTB[r % 10];
            long kinv = KINV[r % 12];

            // 逆毗邻合瓣
            for (int i = 0; i < 8; i += 2) {
                unfold(x, i, i + 1, rb, kinv);
            }

            // 逆环移：[x0,...,x7] -> [x7,x0,...,x6]
            long last = x[7];
            System.arraycopy(x, 0, x, 1, 7);
            x[0] = last;

            // 逆内外合瓣
            for (int i = 0; i < 4; i++) {
                unfold(x, i, i + 4, ra, kinv);
            }
            x[0] ^= RC[r];
        }
        return x;
    }

    /** petal_unfold(a,b,r,kinv)：瓣合步的逆。 */
    private static void unfold(long[] x, int ia, int ib, int r, long kinv) {
        long a = x[ia];
        long b = x[ib];
        b ^= Long.rotateLeft(a, 64 - r);
        a -= b;
        b *= kinv;
        b = Long.rotateRight(b, r) ^ a;
        a -= b;
        x[ia] = a;
        x[ib] = b;
    }

    // ------------------------------------------------------------------
    // 填充
    // ------------------------------------------------------------------
    /** 10* 填充：追加 0x80 再补 0 到 32 字节倍数；已对齐时额外补一整块。 */
    private static byte[] pad10star(byte[] data) {
        int rem = data.length % RATE_BYTES;
        int pad = RATE_BYTES - rem; // 1..32
        byte[] out = Arrays.copyOf(data, data.length + pad);
        out[data.length] = (byte) 0x80;
        return out;
    }

    // ------------------------------------------------------------------
    // JZL-AEAD-256
    // ------------------------------------------------------------------
    private static long[] aeadInit(byte[] key, byte[] nonce) {
        long[] kw = leWords(key, 0);
        long[] nw = {leLong(nonce, 0), leLong(nonce, 8)};
        long[] state = permute(new long[]{
                IV_AEAD_A, nw[0], nw[1], kw[0], kw[1], kw[2], kw[3], IV_AEAD_B
        });
        for (int i = 0; i < 4; i++) {
            state[4 + i] ^= kw[i];
        }
        return state;
    }

    private static long[] absorbAd(long[] state, byte[] ad) {
        if (ad.length > 0) {
            absorbPadded(state, ad);
        }
        state[7] ^= 1L;
        return state;
    }

    /** 吸收 pad10*(data)：完整块直接读输入，只有最后一块用 32 字节临时缓冲。 */
    private static void absorbPadded(long[] state, byte[] data) {
        int n = data.length;
        int full = n / RATE_BYTES;
        int off = 0;
        for (int b = 0; b < full; b++, off += RATE_BYTES) {
            state[0] ^= leLong(data, off);
            state[1] ^= leLong(data, off + 8);
            state[2] ^= leLong(data, off + 16);
            state[3] ^= leLong(data, off + 24);
            permuteInPlace(state);
        }
        int tailLen = n - off;
        byte[] tail = new byte[RATE_BYTES];
        if (tailLen > 0) {
            System.arraycopy(data, off, tail, 0, tailLen);
        }
        tail[tailLen] = (byte) 0x80;
        state[0] ^= leLong(tail, 0);
        state[1] ^= leLong(tail, 8);
        state[2] ^= leLong(tail, 16);
        state[3] ^= leLong(tail, 24);
        permuteInPlace(state);
    }

    private static byte[] finalizeTag(long[] state, byte[] key) {
        long[] kw = leWords(key, 0);
        for (int i = 0; i < 4; i++) {
            state[4 + i] ^= kw[i];
        }
        permuteInPlace(state);
        byte[] tag = new byte[TAG_BYTES];
        putLeLong(tag, 0, state[4]);
        putLeLong(tag, 8, state[5]);
        return tag;
    }

    /** JZL-AEAD-256 加密：返回 ct || tag（tag 16 字节）。 */
    public static byte[] aeadEncrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] associatedData) {
        checkKeyNonce(key, nonce);
        checkData(plaintext, "plaintext");
        checkData(associatedData, "associatedData");

        long[] state = absorbAd(aeadInit(key, nonce), associatedData);
        int n = plaintext.length;
        byte[] out = new byte[n + TAG_BYTES];
        int full = n / RATE_BYTES;
        int off = 0;

        // 完整块：直接读输入字、直接写输出字，无临时数组
        for (int b = 0; b < full; b++, off += RATE_BYTES) {
            long c0 = state[0] ^ leLong(plaintext, off);
            long c1 = state[1] ^ leLong(plaintext, off + 8);
            long c2 = state[2] ^ leLong(plaintext, off + 16);
            long c3 = state[3] ^ leLong(plaintext, off + 24);
            state[0] = c0; state[1] = c1; state[2] = c2; state[3] = c3;
            putLeLong(out, off, c0);
            putLeLong(out, off + 8, c1);
            putLeLong(out, off + 16, c2);
            putLeLong(out, off + 24, c3);
            permuteInPlace(state);
        }

        // 最后一块：0..31 字节明文 + 0x80 + 零填充；take=0 时是整块纯填充块
        int take = n - off;
        byte[] tail = new byte[RATE_BYTES];
        if (take > 0) {
            System.arraycopy(plaintext, off, tail, 0, take);
        }
        tail[take] = (byte) 0x80;
        long c0 = state[0] ^ leLong(tail, 0);
        long c1 = state[1] ^ leLong(tail, 8);
        long c2 = state[2] ^ leLong(tail, 16);
        long c3 = state[3] ^ leLong(tail, 24);
        state[0] = c0; state[1] = c1; state[2] = c2; state[3] = c3;
        putLeLong(tail, 0, c0);
        putLeLong(tail, 8, c1);
        putLeLong(tail, 16, c2);
        putLeLong(tail, 24, c3);
        if (take > 0) {
            System.arraycopy(tail, 0, out, off, take);
        }
        permuteInPlace(state);

        byte[] tag = finalizeTag(state, key);
        System.arraycopy(tag, 0, out, n, TAG_BYTES);
        return out;
    }

    /** JZL-AEAD-256 认证解密：输入 ct || tag；标签失败抛 AuthenticationException。 */
    public static byte[] aeadDecrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] associatedData)
            throws AuthenticationException {
        checkKeyNonce(key, nonce);
        checkData(ciphertext, "ciphertext");
        checkData(associatedData, "associatedData");
        if (ciphertext.length < TAG_BYTES) {
            throw new AuthenticationException("输入长度不足，缺少认证标签");
        }

        int total = ciphertext.length - TAG_BYTES;
        long[] state = absorbAd(aeadInit(key, nonce), associatedData);
        byte[] out = new byte[total];
        int full = total / RATE_BYTES;
        int off = 0;

        // 完整密文块
        for (int b = 0; b < full; b++, off += RATE_BYTES) {
            long c0 = leLong(ciphertext, off);
            long c1 = leLong(ciphertext, off + 8);
            long c2 = leLong(ciphertext, off + 16);
            long c3 = leLong(ciphertext, off + 24);
            putLeLong(out, off, state[0] ^ c0);
            putLeLong(out, off + 8, state[1] ^ c1);
            putLeLong(out, off + 16, state[2] ^ c2);
            putLeLong(out, off + 24, state[3] ^ c3);
            state[0] = c0; state[1] = c1; state[2] = c2; state[3] = c3;
            permuteInPlace(state);
        }

        // 最后一块：已知明文填充为 0x80 00..00，重建 C_full = rate XOR P_full
        int tailLen = total - off;
        byte[] rateBytes = new byte[RATE_BYTES];
        putLeLong(rateBytes, 0, state[0]);
        putLeLong(rateBytes, 8, state[1]);
        putLeLong(rateBytes, 16, state[2]);
        putLeLong(rateBytes, 24, state[3]);
        byte[] fullBlock = new byte[RATE_BYTES];
        if (tailLen > 0) {
            System.arraycopy(ciphertext, off, fullBlock, 0, tailLen);
        }
        for (int i = tailLen; i < RATE_BYTES; i++) {
            fullBlock[i] = (byte) (rateBytes[i] ^ (i == tailLen ? 0x80 : 0x00));
        }
        for (int i = 0; i < tailLen; i++) {
            out[off + i] = (byte) (rateBytes[i] ^ fullBlock[i]);
        }
        state[0] = leLong(fullBlock, 0);
        state[1] = leLong(fullBlock, 8);
        state[2] = leLong(fullBlock, 16);
        state[3] = leLong(fullBlock, 24);
        permuteInPlace(state);

        byte[] expected = finalizeTag(state, key);
        if (!MessageDigest.isEqual(expected, Arrays.copyOfRange(ciphertext, total, ciphertext.length))) {
            throw new AuthenticationException("认证标签校验失败");
        }
        return out;
    }

    // ------------------------------------------------------------------
    // JZL-HASH-256 / JZL-XOF
    // ------------------------------------------------------------------
    /** JZL-HASH-256：返回 32 字节摘要。 */
    public static byte[] hash256(byte[] msg) {
        checkData(msg, "msg");
        long[] state = {IV_HASH, 0, 0, 0, 0, 0, 0, 0};
        permuteInPlace(state);
        absorbPadded(state, msg);
        byte[] out = new byte[32];
        putLeLong(out, 0, state[0]);
        putLeLong(out, 8, state[1]);
        putLeLong(out, 16, state[2]);
        putLeLong(out, 24, state[3]);
        return out;
    }

    /** JZL-XOF：输出 outlen 字节。 */
    public static byte[] xof(byte[] msg, int outlen) {
        checkData(msg, "msg");
        if (outlen < 0) {
            throw new IllegalArgumentException("outlen 必须是非负整数");
        }
        long[] state = {IV_XOF, 0, 0, 0, 0, 0, 0, 0};
        permuteInPlace(state);
        absorbPadded(state, msg);
        byte[] out = new byte[outlen];
        byte[] block = new byte[RATE_BYTES];
        int pos = 0;
        while (pos < outlen) {
            putLeLong(block, 0, state[0]);
            putLeLong(block, 8, state[1]);
            putLeLong(block, 16, state[2]);
            putLeLong(block, 24, state[3]);
            int take = Math.min(32, outlen - pos);
            System.arraycopy(block, 0, out, pos, take);
            pos += take;
            if (pos < outlen) {
                permuteInPlace(state);
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // v1.1 可选密钥承诺包装：ct || tag(16) || kc(32)
    // ------------------------------------------------------------------
    private static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) {
                mac.update(p);
            }
            return mac.doFinal();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static byte[] kcSubkey(byte[] key) {
        return hmacSha256(key, "JZL-512-KC-SUBKEY-v1".getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] kcValue(byte[] key, byte[] nonce, byte[] ad, byte[] ct, byte[] tag) {
        byte[] lengths = new byte[24];
        putLeLong(lengths, 0, ad.length);
        putLeLong(lengths, 8, ct.length);
        putLeLong(lengths, 16, tag.length);
        byte[] sub = kcSubkey(key);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(sub, "HmacSHA256"));
            mac.update("JZL-512-KC-v1".getBytes(StandardCharsets.US_ASCII));
            mac.update((byte) 0);
            mac.update(lengths);
            mac.update(nonce);
            mac.update(ad);
            mac.update(ct);
            mac.update(tag);
            return mac.doFinal();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    /** v1.1 可选包装：带密钥承诺的 AEAD 加密，返回 ct || tag(16) || kc(32)。 */
    public static byte[] aeadEncryptKc(byte[] key, byte[] nonce, byte[] plaintext, byte[] associatedData) {
        byte[] ctTag = aeadEncrypt(key, nonce, plaintext, associatedData);
        int ctLen = ctTag.length - TAG_BYTES;
        byte[] ct = Arrays.copyOfRange(ctTag, 0, ctLen);
        byte[] tag = Arrays.copyOfRange(ctTag, ctLen, ctTag.length);
        byte[] kc = kcValue(key, nonce, associatedData, ct, tag);
        byte[] out = Arrays.copyOf(ctTag, ctTag.length + KC_BYTES);
        System.arraycopy(kc, 0, out, ctTag.length, KC_BYTES);
        return out;
    }

    /** v1.1 可选包装：先校验密钥承诺值，再走基础认证解密。 */
    public static byte[] aeadDecryptKc(byte[] key, byte[] nonce, byte[] ciphertext, byte[] associatedData)
            throws AuthenticationException {
        checkKeyNonce(key, nonce);
        checkData(ciphertext, "ciphertext");
        checkData(associatedData, "associatedData");
        if (ciphertext.length < TAG_BYTES + KC_BYTES) {
            throw new AuthenticationException("输入长度不足，缺少认证标签或密钥承诺值");
        }
        int ctTagLen = ciphertext.length - KC_BYTES;
        byte[] kc = Arrays.copyOfRange(ciphertext, ctTagLen, ciphertext.length);
        byte[] ctTag = Arrays.copyOfRange(ciphertext, 0, ctTagLen);
        byte[] ct = Arrays.copyOfRange(ctTag, 0, ctTagLen - TAG_BYTES);
        byte[] tag = Arrays.copyOfRange(ctTag, ctTagLen - TAG_BYTES, ctTagLen);
        byte[] expected = kcValue(key, nonce, associatedData, ct, tag);
        if (!MessageDigest.isEqual(expected, kc)) {
            throw new AuthenticationException("密钥承诺校验失败");
        }
        return aeadDecrypt(key, nonce, ctTag, associatedData);
    }

    // ------------------------------------------------------------------
    // 十六进制工具与自检
    // ------------------------------------------------------------------
    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String s) {
        if (s == null) {
            throw new IllegalArgumentException("hex 不能为 null");
        }
        String t = s.replaceAll("\\s+", "");
        if ((t.length() & 1) != 0) {
            throw new IllegalArgumentException("hex 长度必须为偶数");
        }
        byte[] out = new byte[t.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(t.charAt(2 * i), 16);
            int lo = Character.digit(t.charAt(2 * i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("非法 hex 字符");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static long[] stateFromHex(String s) {
        byte[] b = fromHex(s);
        if (b.length != 64) {
            throw new IllegalArgumentException("状态必须为 64 字节");
        }
        long[] w = new long[8];
        for (int i = 0; i < 8; i++) {
            w[i] = leLong(b, 8 * i);
        }
        return w;
    }

    private static byte[] stateToBytes(long[] w) {
        byte[] out = new byte[64];
        for (int i = 0; i < 8; i++) {
            putLeLong(out, 8 * i, w[i]);
        }
        return out;
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static void checkHex(String name, byte[] actual, String expected) {
        String got = toHex(actual);
        if (!got.equals(expected)) {
            throw new IllegalStateException(name + " mismatch\n  got:      " + got + "\n  expected: " + expected);
        }
    }

    /** 内建已知答案自检：与 Python 版 kat.json 的若干向量逐位比对。 */
    public static void selftest() throws Exception {
        byte[] zeroKey = new byte[32];
        byte[] zeroNonce = new byte[16];
        byte[] empty = new byte[0];

        checkHex("aead-empty", aeadEncrypt(zeroKey, zeroNonce, empty, empty),
                "7e7dc20db814a6e3ef1c240623197a1c");

        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) i;
        }
        byte[] nonce = new byte[16];
        for (int i = 0; i < 16; i++) {
            nonce[i] = (byte) i;
        }
        byte[] ad = ascii("JZL-512 associated data");
        byte[] pt = ascii("Hello, JZL-512!");
        byte[] ct = aeadEncrypt(key, nonce, pt, ad);
        checkHex("aead-short", ct,
                "851fe15bda2c5bc78c246457f3cf2230452ff16f3df00cbe9120b4ef3a801f");
        if (!Arrays.equals(pt, aeadDecrypt(key, nonce, ct, ad))) {
            throw new IllegalStateException("aead decrypt roundtrip failed");
        }
        byte[] bad = ct.clone();
        bad[0] ^= 1;
        try {
            aeadDecrypt(key, nonce, bad, ad);
            throw new IllegalStateException("tampered ciphertext was not rejected");
        } catch (AuthenticationException expected) {
            // expected
        }

        checkHex("hash-empty", hash256(empty),
                "9648b9b8aa3a8a951e60145b30d99f59233d43395f21978700d27da8e968ad27");
        checkHex("hash-abc", hash256(ascii("abc")),
                "37dc4e66aaac6c829718bbbefd6d47efc19dab23d5eb85295207fa3ad63bd704");
        checkHex("xof-empty-3", xof(empty, 3), "2e3fd9");

        long[] zeroState = new long[8];
        long[] pz = permute(zeroState);
        checkHex("perm-zero", stateToBytes(pz),
                "7c35c0d5828ae206a00c44add83c0d0d0098dadc90801b949761c56b50d3df06"
                + "015390cbdb2d2ba3fb88b3c04ae2ee93ee1818fb4af068346ade9cb5660472f2");
        if (!Arrays.equals(zeroState, invert(pz))) {
            throw new IllegalStateException("invert(permute(0)) != 0");
        }
        for (int i = 0; i < 12; i++) {
            if (KMUL[i] * KINV[i] != 1L) {
                throw new IllegalStateException("KMUL*KINV != 1 at " + i);
            }
        }

        byte[] blob = aeadEncryptKc(zeroKey, zeroNonce, empty, empty);
        checkHex("aead-kc-empty", blob,
                "7e7dc20db814a6e3ef1c240623197a1c1ae3881740544140c0b4ccc74e7f802a"
                + "70b242ca403b1d392d2c63a6dfcd35b1");
        if (!Arrays.equals(empty, aeadDecryptKc(zeroKey, zeroNonce, blob, empty))) {
            throw new IllegalStateException("aead-kc decrypt roundtrip failed");
        }

        System.out.println("JZL-512 Java selftest OK (v" + VERSION + ")");
    }

    private static void usage() {
        System.out.println("JZL-512 Java v" + VERSION);
        System.out.println("  java Jzl512 selftest");
        System.out.println("  java Jzl512 aead-enc <keyHex> <nonceHex> <adHex> <ptHex>");
        System.out.println("  java Jzl512 aead-dec <keyHex> <nonceHex> <adHex> <ctTagHex>");
        System.out.println("  java Jzl512 kc-enc   <keyHex> <nonceHex> <adHex> <ptHex>");
        System.out.println("  java Jzl512 kc-dec   <keyHex> <nonceHex> <adHex> <ctTagKcHex>");
        System.out.println("  java Jzl512 hash <msgHex>");
        System.out.println("  java Jzl512 xof  <msgHex> <outlen>");
        System.out.println("  java Jzl512 perm <stateHex64Bytes>");
        System.out.println("  java Jzl512 perm-inv <stateHex64Bytes>");
    }

    public static void main(String[] args) {
        if (args.length == 0 || "selftest".equals(args[0])) {
            try {
                selftest();
            } catch (Throwable t) {
                System.err.println("selftest failed: " + t);
                System.exit(1);
            }
            return;
        }
        try {
            switch (args[0]) {
                case "aead-enc":
                    System.out.println(toHex(aeadEncrypt(fromHex(args[1]), fromHex(args[2]),
                            fromHex(args[4]), fromHex(args[3]))));
                    break;
                case "aead-dec":
                    System.out.println(toHex(aeadDecrypt(fromHex(args[1]), fromHex(args[2]),
                            fromHex(args[4]), fromHex(args[3]))));
                    break;
                case "kc-enc":
                    System.out.println(toHex(aeadEncryptKc(fromHex(args[1]), fromHex(args[2]),
                            fromHex(args[4]), fromHex(args[3]))));
                    break;
                case "kc-dec":
                    System.out.println(toHex(aeadDecryptKc(fromHex(args[1]), fromHex(args[2]),
                            fromHex(args[4]), fromHex(args[3]))));
                    break;
                case "hash":
                    System.out.println(toHex(hash256(fromHex(args[1]))));
                    break;
                case "xof":
                    System.out.println(toHex(xof(fromHex(args[1]), Integer.parseInt(args[2]))));
                    break;
                case "perm":
                    System.out.println(toHex(stateToBytes(permute(stateFromHex(args[1])))));
                    break;
                case "perm-inv":
                    System.out.println(toHex(stateToBytes(invert(stateFromHex(args[1])))));
                    break;
                default:
                    usage();
                    System.exit(2);
            }
        } catch (Exception e) {
            System.err.println("错误: " + e.getMessage());
            System.exit(2);
        }
    }
}
