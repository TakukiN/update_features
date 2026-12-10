package local.fota.client;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;

import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/**
 * 端末の識別鍵（REQ-FOTA-C10）。AndroidKeyStore で EC P-256 鍵を作り、外へは取り出せない。
 * StrongBox があればそこに置き、無ければ TEE に置く。
 * 端末 ID は公開鍵（SPKI）の SHA-256 の先頭 16 バイト。サーバも同じ方法で確かめる。
 */
final class DeviceKey {
    private DeviceKey() { }

    private static final String ALIAS = "fota_device_key";
    private static final String KS = "AndroidKeyStore";

    static synchronized void ensure() throws Exception {
        KeyStore ks = KeyStore.getInstance(KS);
        ks.load(null);
        if (ks.containsAlias(ALIAS)) return;
        try {
            generate(true);
        } catch (StrongBoxUnavailableException e) {
            generate(false);
        }
    }

    private static void generate(boolean strongBox) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KS);
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
        if (strongBox) b.setIsStrongBoxBacked(true);
        g.initialize(b.build());
        g.generateKeyPair();
    }

    static boolean exists() {
        try {
            KeyStore ks = KeyStore.getInstance(KS);
            ks.load(null);
            return ks.containsAlias(ALIAS);
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] publicKeySpki() throws Exception {
        KeyStore ks = KeyStore.getInstance(KS);
        ks.load(null);
        return ks.getCertificate(ALIAS).getPublicKey().getEncoded();
    }

    static String deviceId() throws Exception {
        byte[] h = Fota.sha256(publicKeySpki());
        byte[] id = new byte[16];
        System.arraycopy(h, 0, id, 0, 16);
        return Fota.hex(id);
    }

    static byte[] sign(byte[] msg) throws Exception {
        KeyStore ks = KeyStore.getInstance(KS);
        ks.load(null);
        PrivateKey k = (PrivateKey) ks.getKey(ALIAS, null);
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(k);
        s.update(msg);
        return s.sign();
    }

    /** 鍵の保護レベル: "StrongBox" / "TEE" / "Software" / "不明" */
    static String securityLevel() {
        try {
            KeyStore ks = KeyStore.getInstance(KS);
            ks.load(null);
            PrivateKey k = (PrivateKey) ks.getKey(ALIAS, null);
            KeyInfo info = KeyFactory.getInstance(k.getAlgorithm(), KS).getKeySpec(k, KeyInfo.class);
            switch (info.getSecurityLevel()) {
                case KeyProperties.SECURITY_LEVEL_STRONGBOX: return "StrongBox";
                case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return "TEE";
                case KeyProperties.SECURITY_LEVEL_SOFTWARE: return "Software";
                default: return "不明";
            }
        } catch (Exception e) {
            return "不明";
        }
    }

    static void delete() {
        try {
            KeyStore ks = KeyStore.getInstance(KS);
            ks.load(null);
            ks.deleteEntry(ALIAS);
        } catch (Exception ignored) {
            // 無い
        }
    }
}
