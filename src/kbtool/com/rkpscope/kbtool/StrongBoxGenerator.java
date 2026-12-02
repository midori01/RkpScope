package com.rkpscope.kbtool;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.Locale;
import java.util.TimeZone;

final class StrongBoxGenerator {

    private static final long VALIDITY_SECONDS = 3650L * 86400L;

    private static final int KU_DIGITAL_SIGNATURE = 0x80;
    private static final int KU_KEY_CERT_SIGN = 0x04;
    private static final int KU_CRL_SIGN = 0x02;

    private static final byte[] OID_O = Der.oid(2, 5, 4, 10);
    private static final byte[] OID_CN = Der.oid(2, 5, 4, 3);
    private static final byte[] OID_SKI = Der.oid(2, 5, 29, 14);
    private static final byte[] OID_AKI = Der.oid(2, 5, 29, 35);
    private static final byte[] OID_BASIC_CONSTRAINTS = Der.oid(2, 5, 29, 19);
    private static final byte[] OID_KEY_USAGE = Der.oid(2, 5, 29, 15);
    private static final byte[] OID_PRIME256V1 = Der.oid(1, 2, 840, 10045, 3, 1, 7);

    private static final byte[] ALG_ECDSA_SHA256 =
            Der.seq(Der.oid(1, 2, 840, 10045, 4, 3, 2));
    private static final byte[] ALG_RSA_SHA256 =
            Der.seq(Der.oid(1, 2, 840, 113549, 1, 1, 11), Der.nullVal());

    private static final String ORG = "StrongBox";

    private StrongBoxGenerator() {}

    static void writeKeybox(String outPath) throws GeneralSecurityException, IOException {
        File outFile = new File(outPath);
        File partFile = new File(outPath + ".part");
        boolean ok = false;
        try {
            String xml = generateKeyboxXml();
            try (FileOutputStream fos = new FileOutputStream(partFile)) {
                fos.write(xml.getBytes(StandardCharsets.UTF_8));
            }
            if (!partFile.renameTo(outFile)) {
                throw new IOException("failed to rename " + partFile + " to " + outFile);
            }
            ok = true;
        } finally {
            if (!ok) {
                partFile.delete();
            }
        }
    }

    private static String generateKeyboxXml() throws GeneralSecurityException, IOException {
        SecureRandom rng = new SecureRandom();
        long notBefore = System.currentTimeMillis() / 1000L;
        long notAfter = notBefore + VALIDITY_SECONDS;

        Chain ec = generateChain(false, rng, notBefore, notAfter);
        Chain rsa = generateChain(true, rng, notBefore, notAfter);

        StringBuilder sb = new StringBuilder(12288);
        sb.append("<?xml version=\"1.0\"?>\n");
        sb.append("<AndroidAttestation>\n");
        sb.append("  <NumberOfKeyboxes>1</NumberOfKeyboxes>\n");
        sb.append("  <Keybox DeviceID=\"strongbox-local\">\n");
        appendKeyXml(sb, "ecdsa", "EC PRIVATE KEY", ec);
        appendKeyXml(sb, "rsa", "RSA PRIVATE KEY", rsa);
        sb.append("  </Keybox>\n");
        sb.append("</AndroidAttestation>\n");
        return sb.toString();
    }

    private static void appendKeyXml(StringBuilder sb, String alg, String keyPemLabel, Chain chain) {
        sb.append("    <Key algorithm=\"").append(alg).append("\">\n");
        sb.append("      <PrivateKey format=\"pem\">\n");
        appendPem(sb, keyPemLabel, chain.leafPrivateKeyDer);
        sb.append("      </PrivateKey>\n");
        sb.append("      <CertificateChain>\n");
        sb.append("        <NumberOfCertificates>3</NumberOfCertificates>\n");
        appendCertXml(sb, chain.leafCertDer);
        appendCertXml(sb, chain.subCertDer);
        appendCertXml(sb, chain.rootCertDer);
        sb.append("      </CertificateChain>\n");
        sb.append("    </Key>\n");
    }

    private static void appendCertXml(StringBuilder sb, byte[] certDer) {
        sb.append("        <Certificate format=\"pem\">\n");
        appendPem(sb, "CERTIFICATE", certDer);
        sb.append("        </Certificate>\n");
    }

    private static void appendPem(StringBuilder sb, String label, byte[] der) {
        sb.append("-----BEGIN ").append(label).append("-----\n");
        String b64 = Base64.getEncoder().encodeToString(der);
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END ").append(label).append("-----\n");
    }

    private static Chain generateChain(boolean rsa, SecureRandom rng, long notBefore, long notAfter)
            throws GeneralSecurityException, IOException {
        KeyPair rootKp = generateKeyPair(rsa, rng);
        KeyPair subKp = generateKeyPair(rsa, rng);
        KeyPair leafKp = generateKeyPair(rsa, rng);

        String rootCn = rsa ? "StrongBox Local Root CA RSA" : "StrongBox Local Root CA";
        String subCn = rsa ? "StrongBox Local Sub CA RSA" : "StrongBox Local Sub CA";
        String leafCn = rsa ? "StrongBox Attestation Key RSA" : "StrongBox Attestation Key EC";

        byte[] rootName = buildName(ORG, rootCn);
        byte[] subName = buildName(ORG, subCn);
        byte[] leafName = buildName(ORG, leafCn);

        byte[] rootSpki = rootKp.getPublic().getEncoded();
        byte[] subSpki = subKp.getPublic().getEncoded();
        byte[] leafSpki = leafKp.getPublic().getEncoded();

        byte[] rootSki = sha1(spkiPublicKeyBytes(rootSpki));
        byte[] subSki = sha1(spkiPublicKeyBytes(subSpki));
        byte[] leafSki = sha1(spkiPublicKeyBytes(leafSpki));

        byte[] sigAlgDer = rsa ? ALG_RSA_SHA256 : ALG_ECDSA_SHA256;
        String jcaSigAlg = rsa ? "SHA256withRSA" : "SHA256withECDSA";

        byte[] rootCert = buildCert(
                rng, sigAlgDer, jcaSigAlg, rootKp.getPrivate(),
                rootName, rootName, notBefore, notAfter, rootSpki,
                rootSki, rootSki, -1, KU_DIGITAL_SIGNATURE | KU_KEY_CERT_SIGN | KU_CRL_SIGN);
        byte[] subCert = buildCert(
                rng, sigAlgDer, jcaSigAlg, rootKp.getPrivate(),
                rootName, subName, notBefore, notAfter, subSpki,
                subSki, rootSki, 1, KU_DIGITAL_SIGNATURE | KU_KEY_CERT_SIGN);
        byte[] leafCert = buildCert(
                rng, sigAlgDer, jcaSigAlg, subKp.getPrivate(),
                subName, leafName, notBefore, notAfter, leafSpki,
                leafSki, subSki, 0, KU_DIGITAL_SIGNATURE | KU_KEY_CERT_SIGN);

        byte[] leafPrivDer = rsa
                ? Der.readChild(leafKp.getPrivate().getEncoded(), 2, 0x04)
                : encodeSec1EcPrivateKey(leafKp, leafSpki);

        return new Chain(leafPrivDer, leafCert, subCert, rootCert);
    }

    private static KeyPair generateKeyPair(boolean rsa, SecureRandom rng) throws GeneralSecurityException {
        if (rsa) {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4), rng);
            return kpg.generateKeyPair();
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), rng);
        return kpg.generateKeyPair();
    }

    private static byte[] buildCert(
            SecureRandom rng,
            byte[] sigAlgDer,
            String jcaSigAlg,
            PrivateKey signerKey,
            byte[] issuerName,
            byte[] subjectName,
            long notBefore,
            long notAfter,
            byte[] spki,
            byte[] ski,
            byte[] aki,
            int pathLen,
            int keyUsageMask) throws GeneralSecurityException {
        byte[] serial = Der.integer(randomSerial(rng));
        byte[] validity = Der.seq(Der.time(notBefore), Der.time(notAfter));

        byte[] extSki = Der.seq(OID_SKI, Der.octetString(Der.octetString(ski)));
        byte[] extAki = Der.seq(OID_AKI, Der.octetString(Der.seq(Der.tlv(0x80, aki))));

        byte[] bcVal = pathLen < 0
                ? Der.seq(Der.boolTrue())
                : Der.seq(Der.boolTrue(), Der.integer(pathLen));
        byte[] extBc = Der.seq(OID_BASIC_CONSTRAINTS, Der.boolTrue(), Der.octetString(bcVal));

        int unusedBits = Integer.numberOfTrailingZeros(keyUsageMask & 0xFF);
        byte[] kuVal = Der.bitString(unusedBits, new byte[]{(byte) keyUsageMask});
        byte[] extKu = Der.seq(OID_KEY_USAGE, Der.boolTrue(), Der.octetString(kuVal));

        byte[] extensions = Der.explicit(3, Der.seq(extSki, extAki, extBc, extKu));
        byte[] tbs = Der.seq(
                Der.explicit(0, Der.integer(2)),
                serial,
                sigAlgDer,
                issuerName,
                validity,
                subjectName,
                spki,
                extensions);

        Signature sig = Signature.getInstance(jcaSigAlg);
        sig.initSign(signerKey, rng);
        sig.update(tbs);
        byte[] sigBytes = sig.sign();

        return Der.seq(tbs, sigAlgDer, Der.bitString(0, sigBytes));
    }

    private static BigInteger randomSerial(SecureRandom rng) {
        byte[] buf = new byte[20];
        BigInteger serial;
        do {
            rng.nextBytes(buf);
            buf[0] &= 0x7F;
            serial = new BigInteger(1, buf);
        } while (serial.signum() == 0);
        return serial;
    }

    private static byte[] buildName(String org, String cn) {
        return Der.seq(
                Der.set(Der.seq(OID_O, Der.utf8String(org))),
                Der.set(Der.seq(OID_CN, Der.utf8String(cn))));
    }

    private static byte[] spkiPublicKeyBytes(byte[] spki) throws IOException {
        byte[] bitStringVal = Der.readChild(spki, 1, 0x03);
        if (bitStringVal.length < 2 || bitStringVal[0] != 0) {
            throw new IOException("unexpected SPKI BIT STRING");
        }
        return Arrays.copyOfRange(bitStringVal, 1, bitStringVal.length);
    }

    private static byte[] encodeSec1EcPrivateKey(KeyPair kp, byte[] spki) throws IOException {
        byte[] raw = ((ECPrivateKey) kp.getPrivate()).getS().toByteArray();
        byte[] d = new byte[32];
        int srcPos = raw.length > 32 ? raw.length - 32 : 0;
        int len = Math.min(raw.length, 32);
        System.arraycopy(raw, srcPos, d, 32 - len, len);

        byte[] pubPoint = spkiPublicKeyBytes(spki);
        return Der.seq(
                Der.integer(1),
                Der.octetString(d),
                Der.explicit(0, OID_PRIME256V1),
                Der.explicit(1, Der.bitString(0, pubPoint)));
    }

    private static byte[] sha1(byte[] data) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-1").digest(data);
    }

    private static final class Chain {
        final byte[] leafPrivateKeyDer;
        final byte[] leafCertDer;
        final byte[] subCertDer;
        final byte[] rootCertDer;

        Chain(byte[] leafPrivateKeyDer, byte[] leafCertDer, byte[] subCertDer, byte[] rootCertDer) {
            this.leafPrivateKeyDer = leafPrivateKeyDer;
            this.leafCertDer = leafCertDer;
            this.subCertDer = subCertDer;
            this.rootCertDer = rootCertDer;
        }
    }

    private static final class Der {
        private Der() {}

        static byte[] tlv(int tag, byte[]... parts) {
            int total = 0;
            for (byte[] p : parts) {
                total += p.length;
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream(total + 6);
            out.write(tag);
            writeLength(out, total);
            for (byte[] p : parts) {
                out.write(p, 0, p.length);
            }
            return out.toByteArray();
        }

        private static void writeLength(ByteArrayOutputStream out, int len) {
            if (len < 0x80) {
                out.write(len);
            } else {
                int n = (Integer.SIZE - Integer.numberOfLeadingZeros(len) + 7) / 8;
                out.write(0x80 | n);
                for (int i = n - 1; i >= 0; i--) {
                    out.write((len >>> (i * 8)) & 0xFF);
                }
            }
        }

        static byte[] seq(byte[]... parts) {
            return tlv(0x30, parts);
        }

        static byte[] set(byte[]... parts) {
            return tlv(0x31, parts);
        }

        static byte[] explicit(int tagNum, byte[] content) {
            return tlv(0xA0 | tagNum, content);
        }

        static byte[] integer(BigInteger v) {
            return tlv(0x02, v.toByteArray());
        }

        static byte[] integer(int v) {
            return integer(BigInteger.valueOf(v));
        }

        static byte[] boolTrue() {
            return new byte[]{0x01, 0x01, (byte) 0xFF};
        }

        static byte[] nullVal() {
            return new byte[]{0x05, 0x00};
        }

        static byte[] octetString(byte[] data) {
            return tlv(0x04, data);
        }

        static byte[] bitString(int unusedBits, byte[] data) {
            return tlv(0x03, new byte[]{(byte) unusedBits}, data);
        }

        static byte[] utf8String(String s) {
            return tlv(0x0C, s.getBytes(StandardCharsets.UTF_8));
        }

        static byte[] oid(int... arcs) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(arcs[0] * 40 + arcs[1]);
            for (int i = 2; i < arcs.length; i++) {
                int v = arcs[i];
                if (v < 0x80) {
                    out.write(v);
                } else {
                    byte[] tmp = new byte[5];
                    int n = 0;
                    tmp[n++] = (byte) (v & 0x7F);
                    v >>>= 7;
                    while (v != 0) {
                        tmp[n++] = (byte) ((v & 0x7F) | 0x80);
                        v >>>= 7;
                    }
                    for (int j = n - 1; j >= 0; j--) {
                        out.write(tmp[j]);
                    }
                }
            }
            return tlv(0x06, out.toByteArray());
        }

        static byte[] time(long epochSec) {
            Calendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"), Locale.US);
            cal.setTimeInMillis(epochSec * 1000L);
            int year = cal.get(Calendar.YEAR);
            int month = cal.get(Calendar.MONTH) + 1;
            int day = cal.get(Calendar.DAY_OF_MONTH);
            int hour = cal.get(Calendar.HOUR_OF_DAY);
            int min = cal.get(Calendar.MINUTE);
            int sec = cal.get(Calendar.SECOND);
            if (year >= 1950 && year <= 2049) {
                String s = String.format(
                        Locale.US, "%02d%02d%02d%02d%02d%02dZ",
                        year % 100, month, day, hour, min, sec);
                return tlv(0x17, s.getBytes(StandardCharsets.US_ASCII));
            }
            String s = String.format(
                    Locale.US, "%04d%02d%02d%02d%02d%02dZ",
                    year, month, day, hour, min, sec);
            return tlv(0x18, s.getBytes(StandardCharsets.US_ASCII));
        }

        static byte[] readChild(byte[] der, int childIndex, int expectedTag) throws IOException {
            int[] outer = readTlvBounds(der, 0, der.length);
            if (outer[0] != 0x30 || outer[2] != der.length) {
                throw new IOException("expected outer DER SEQUENCE");
            }
            int pos = outer[1];
            int limit = outer[2];
            for (int i = 0; i <= childIndex; i++) {
                int[] child = readTlvBounds(der, pos, limit);
                if (i == childIndex) {
                    if (child[0] != expectedTag) {
                        throw new IOException("unexpected DER tag: 0x" + Integer.toHexString(child[0]));
                    }
                    return Arrays.copyOfRange(der, child[1], child[2]);
                }
                pos = child[2];
            }
            throw new IOException("DER child index out of range");
        }

        // Returns {tag, valueStart, valueEnd}.
        private static int[] readTlvBounds(byte[] der, int pos, int limit) throws IOException {
            if (pos + 2 > limit) {
                throw new IOException("truncated DER TLV");
            }
            int tag = der[pos++] & 0xFF;
            int lenByte = der[pos++] & 0xFF;
            int len;
            if (lenByte < 0x80) {
                len = lenByte;
            } else {
                int n = lenByte & 0x7F;
                if (n == 0 || n > 4 || pos + n > limit) {
                    throw new IOException("invalid DER length");
                }
                len = 0;
                for (int i = 0; i < n; i++) {
                    len = (len << 8) | (der[pos++] & 0xFF);
                }
                if (len < 0) {
                    throw new IOException("negative DER length");
                }
            }
            if (pos + len > limit) {
                throw new IOException("DER length exceeds bounds");
            }
            return new int[]{tag, pos, pos + len};
        }
    }
}
