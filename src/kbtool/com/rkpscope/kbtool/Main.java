package com.rkpscope.kbtool;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class Main {

    private static final int MAX_XML_BYTES = 512 * 1024;
    private static final int MAX_STATUS_BYTES = 4 * 1024 * 1024;
    private static final int HTTP_CONNECT_TIMEOUT_MS = 8000;
    private static final int HTTP_READ_TIMEOUT_MS = 12000;
    private static final String DEFAULT_STATUS_URL = "https://android.googleapis.com/attestation/status";
    private static final String OID_PROVISIONING_INFO = "1.3.6.1.4.1.11129.2.1.30";
    private static final int MAX_CBOR_DEPTH = 8;

    private static final Pattern XML_COMMENT_RE = Pattern.compile("<!--.*?-->", Pattern.DOTALL);
    private static final Pattern ATTR_TOKEN_RE = Pattern.compile(
            "\\s*([A-Za-z_:][A-Za-z0-9_.:-]*)\\s*=\\s*(\"[^\"]*+\"|'[^']*+')");
    private static final Pattern CERT_PEM_RE = Pattern.compile(
            "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", Pattern.DOTALL);
    private static final Pattern WHITESPACE_RE = Pattern.compile("\\s+");
    private static final Map<String, String> DN_OID_MAP = createDnOidMap();

    private Main() {}

    private static Map<String, String> createDnOidMap() {
        Map<String, String> map = new HashMap<String, String>();
        map.put("2.5.4.5", "SERIALNUMBER");
        map.put("2.5.4.12", "TITLE");
        map.put("2.5.4.4", "SN");
        map.put("2.5.4.42", "GIVENNAME");
        map.put("2.5.4.43", "INITIALS");
        map.put("2.5.4.44", "GENERATION");
        map.put("2.5.4.46", "DNQ");
        map.put("1.2.840.113549.1.9.1", "E");
        return Collections.unmodifiableMap(map);
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            printUsageAndExit();
        }
        String cmd = args[0];
        if ("gen-strongbox".equals(cmd)) {
            if (args.length != 2 || args[1].isEmpty()) {
                printUsageAndExit();
            }
            try {
                StrongBoxGenerator.writeKeybox(args[1]);
            } catch (Exception e) {
                System.err.println("kbtool failed: " + errorText(e));
                System.exit(1);
            }
        } else if ("inspect".equals(cmd)) {
            if (args.length < 2) {
                printUsageAndExit();
            }
            System.out.println(runInspect(args));
        } else if ("revocation".equals(cmd)) {
            if (args.length < 2) {
                printUsageAndExit();
            }
            RevocationResult res = runRevocation(args);
            System.out.println(res.json);
            if (!res.ok) {
                System.exit(1);
            }
        } else {
            printUsageAndExit();
        }
    }

    private static void printUsageAndExit() {
        System.err.println("usage: com.rkpscope.kbtool.Main <gen-strongbox <out>|inspect <xml...>|revocation <xml...>>");
        System.exit(2);
    }

    private static String runInspect(String[] args) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\"files\":[");
        for (int i = 1; i < args.length; i++) {
            if (i > 1) {
                sb.append(',');
            }
            String path = args[i];
            try {
                ParsedFile pf = parseKeyboxFile(path);
                appendInspectFileOk(sb, pf);
            } catch (Exception | StackOverflowError e) {
                appendInspectFileError(sb, path, errorText(e));
            }
        }
        sb.append("]}");
        return sb.toString();
    }

    private static void appendInspectFileOk(StringBuilder sb, ParsedFile pf) {
        ParsedKeybox first = pf.keyboxes.get(0);
        sb.append("{\"path\":");
        appendJsonString(sb, pf.path);
        sb.append(",\"ok\":true,\"error\":null,\"device_id\":");
        appendJsonString(sb, first.deviceId);
        sb.append(",\"keys\":");
        appendKeysArray(sb, first.keys);
        sb.append(",\"keyboxes\":[");
        for (int b = 0; b < pf.keyboxes.size(); b++) {
            if (b > 0) {
                sb.append(',');
            }
            ParsedKeybox kb = pf.keyboxes.get(b);
            sb.append("{\"device_id\":");
            appendJsonString(sb, kb.deviceId);
            sb.append(",\"keys\":");
            appendKeysArray(sb, kb.keys);
            sb.append('}');
        }
        sb.append("]}");
    }

    private static void appendKeysArray(StringBuilder sb, List<ParsedKey> keys) {
        sb.append('[');
        for (int k = 0; k < keys.size(); k++) {
            if (k > 0) {
                sb.append(',');
            }
            ParsedKey key = keys.get(k);
            sb.append("{\"alg\":");
            appendJsonString(sb, key.alg);
            sb.append(",\"certs\":[");
            long minNotAfter = Long.MAX_VALUE;
            long maxNotBefore = Long.MIN_VALUE;
            for (int c = 0; c < key.certs.size(); c++) {
                if (c > 0) {
                    sb.append(',');
                }
                ParsedCert cert = key.certs.get(c);
                if (cert.notAfter < minNotAfter) {
                    minNotAfter = cert.notAfter;
                }
                if (cert.notBefore > maxNotBefore) {
                    maxNotBefore = cert.notBefore;
                }
                sb.append("{\"subject\":");
                appendJsonString(sb, cert.subject);
                sb.append(",\"issuer\":");
                appendJsonString(sb, cert.issuer);
                sb.append(",\"serial\":");
                appendJsonString(sb, cert.serial);
                sb.append(",\"not_before\":").append(cert.notBefore);
                sb.append(",\"not_after\":").append(cert.notAfter);
                if (cert.provisioningJson != null) {
                    sb.append(",\"provisioning\":").append(cert.provisioningJson);
                }
                sb.append('}');
            }
            sb.append("],\"chain_not_after\":").append(minNotAfter);
            sb.append(",\"chain_not_before\":").append(maxNotBefore).append('}');
        }
        sb.append(']');
    }

    private static void appendInspectFileError(StringBuilder sb, String path, String err) {
        sb.append("{\"path\":");
        appendJsonString(sb, path);
        sb.append(",\"ok\":false,\"error\":");
        appendJsonString(sb, err);
        sb.append(",\"device_id\":null,\"keys\":[],\"keyboxes\":[]}");
    }

    private static RevocationResult runRevocation(String[] args) {
        List<ParsedFile> parsedFiles = new ArrayList<ParsedFile>();
        List<FileError> errors = new ArrayList<FileError>();
        try {
            int checkable = 0;
            int skippedLocal = 0;
            int unsupported = 0;
            for (int i = 1; i < args.length; i++) {
                String path = args[i];
                ParsedFile pf;
                try {
                    pf = parseKeyboxFile(path);
                } catch (Exception | StackOverflowError e) {
                    errors.add(new FileError(path, errorText(e)));
                    continue;
                }
                parsedFiles.add(pf);
                for (int b = 0; b < pf.keyboxes.size(); b++) {
                    ParsedKeybox kb = pf.keyboxes.get(b);
                    if ("strongbox-local".equals(kb.deviceId)) {
                        for (int k = 0; k < kb.keys.size(); k++) {
                            skippedLocal += kb.keys.get(k).certs.size();
                        }
                        continue;
                    }
                    for (int k = 0; k < kb.keys.size(); k++) {
                        List<ParsedCert> certs = kb.keys.get(k).certs;
                        for (int c = 0; c < certs.size(); c++) {
                            String serial = certs.get(c).serial;
                            if (serial.startsWith("-") || "0".equals(serial)) {
                                unsupported++;
                            } else {
                                checkable++;
                            }
                        }
                    }
                }
            }
            if (parsedFiles.isEmpty()) {
                throw new IOException(errors.size() == 1 ? errors.get(0).error : "no valid keybox files");
            }
            if (checkable == 0 && skippedLocal == 0) {
                throw new IOException("no supported certificates to check");
            }

            long fetched = 0L;
            List<RevocationMatch> matches = new ArrayList<RevocationMatch>();
            if (checkable > 0) {
                Map<String, Map<String, Object>> entries = parseRevocationEntries(fetchStatusBody());
                fetched = System.currentTimeMillis() / 1000L;

                for (int i = 0; i < parsedFiles.size(); i++) {
                    ParsedFile pf = parsedFiles.get(i);
                    for (int b = 0; b < pf.keyboxes.size(); b++) {
                        ParsedKeybox kb = pf.keyboxes.get(b);
                        if ("strongbox-local".equals(kb.deviceId)) {
                            continue;
                        }
                        for (int k = 0; k < kb.keys.size(); k++) {
                            List<ParsedCert> certs = kb.keys.get(k).certs;
                            for (int c = 0; c < certs.size(); c++) {
                                String serial = certs.get(c).serial;
                                if (serial.startsWith("-") || "0".equals(serial)) {
                                    continue;
                                }
                                Map<String, Object> entry = entries.get(serial);
                                if (entry != null) {
                                    String status = stringField(entry, "status");
                                    String reason = stringField(entry, "reason");
                                    matches.add(new RevocationMatch(pf.path, serial, status, reason));
                                }
                            }
                        }
                    }
                }
            }

            StringBuilder sb = new StringBuilder(512);
            sb.append("{\"ok\":true,\"fetched\":").append(fetched);
            sb.append(",\"checked\":").append(checkable);
            sb.append(",\"skipped_local\":").append(skippedLocal);
            sb.append(",\"unsupported\":").append(unsupported);
            sb.append(",\"matches\":[");
            for (int i = 0; i < matches.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                RevocationMatch m = matches.get(i);
                sb.append("{\"path\":");
                appendJsonString(sb, m.path);
                sb.append(",\"serial\":");
                appendJsonString(sb, m.serial);
                sb.append(",\"status\":");
                appendJsonString(sb, m.status);
                sb.append(",\"reason\":");
                appendJsonString(sb, m.reason);
                sb.append('}');
            }
            sb.append("],\"errors\":");
            appendFileErrors(sb, errors);
            sb.append('}');
            return new RevocationResult(true, sb.toString());
        } catch (Exception | StackOverflowError e) {
            StringBuilder sb = new StringBuilder(128);
            sb.append("{\"ok\":false,\"error\":");
            appendJsonString(sb, errorText(e));
            sb.append(",\"errors\":");
            appendFileErrors(sb, errors);
            sb.append('}');
            return new RevocationResult(false, sb.toString());
        }
    }

    private static void appendFileErrors(StringBuilder sb, List<FileError> errors) {
        sb.append('[');
        for (int i = 0; i < errors.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            FileError fe = errors.get(i);
            sb.append("{\"path\":");
            appendJsonString(sb, fe.path);
            sb.append(",\"error\":");
            appendJsonString(sb, fe.error);
            sb.append('}');
        }
        sb.append(']');
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, Object>> parseRevocationEntries(String body) throws IOException {
        Object root;
        try {
            root = JsonParser.parse(body);
        } catch (JsonParser.DuplicateKeyException e) {
            throw new IOException("unexpected revocation list format", e);
        }
        if (!(root instanceof Map)) {
            throw new IOException("unexpected revocation list format");
        }
        Object entriesObj = ((Map<String, Object>) root).get("entries");
        if (!(entriesObj instanceof Map)) {
            throw new IOException("unexpected revocation list format");
        }
        Map<String, Object> rawEntries = (Map<String, Object>) entriesObj;
        Map<String, Map<String, Object>> normalized =
                new HashMap<String, Map<String, Object>>(rawEntries.size() * 2 + 1);
        for (Map.Entry<String, Object> e : rawEntries.entrySet()) {
            if (!(e.getValue() instanceof Map)) {
                throw new IOException("unexpected revocation list format");
            }
            Map<String, Object> entry = (Map<String, Object>) e.getValue();
            if ((entry.containsKey("status") && !(entry.get("status") instanceof String))
                    || (entry.containsKey("reason") && !(entry.get("reason") instanceof String))) {
                throw new IOException("unexpected revocation list format");
            }
            String normKey = normalizeSerialKey(e.getKey());
            if (!normKey.isEmpty()) {
                if (normalized.containsKey(normKey)) {
                    throw new IOException("unexpected revocation list format");
                }
                normalized.put(normKey, entry);
            }
        }
        return normalized;
    }

    private static String normalizeSerialKey(String key) {
        String lower = key.toLowerCase(Locale.US);
        int i = 0;
        while (i < lower.length() && lower.charAt(i) == '0') {
            i++;
        }
        return (i == lower.length()) ? (lower.isEmpty() ? "" : "0") : lower.substring(i);
    }

    private static String stringField(Map<String, Object> map, String key) {
        Object val = map.get(key);
        return (val instanceof String) ? (String) val : "";
    }

    private static String fetchStatusBody() throws IOException {
        String override = System.getenv("KBTOOL_STATUS_URL");
        boolean hasOverride = override != null && !override.isEmpty();
        String urlStr = hasOverride ? override : DEFAULT_STATUS_URL;
        URL url = new URL(urlStr);
        String proto = url.getProtocol().toLowerCase(Locale.US);
        if (!"https".equals(proto) && !(hasOverride && "file".equals(proto))) {
            throw new IOException("unsupported URL scheme: " + proto);
        }

        URLConnection conn = url.openConnection();
        conn.setConnectTimeout(HTTP_CONNECT_TIMEOUT_MS);
        conn.setReadTimeout(HTTP_READ_TIMEOUT_MS);
        if (conn instanceof HttpURLConnection) {
            HttpURLConnection http = (HttpURLConnection) conn;
            http.setRequestMethod("GET");
            try {
                int code = http.getResponseCode();
                if (code != 200) {
                    throw new IOException("HTTP " + code);
                }
                try (InputStream in = http.getInputStream()) {
                    return new String(readBounded(in, MAX_STATUS_BYTES, "status response exceeds 4 MB"),
                            StandardCharsets.UTF_8);
                }
            } finally {
                http.disconnect();
            }
        }
        try (InputStream in = conn.getInputStream()) {
            return new String(readBounded(in, MAX_STATUS_BYTES, "status response exceeds 4 MB"),
                    StandardCharsets.UTF_8);
        }
    }

    private static ParsedFile parseKeyboxFile(String path) throws IOException, GeneralSecurityException {
        if (path.isEmpty()) {
            throw new IOException("empty path");
        }
        byte[] raw;
        try (InputStream in = new FileInputStream(path)) {
            raw = readBounded(in, MAX_XML_BYTES, "file exceeds 512 KB");
        }
        String xml = XML_COMMENT_RE.matcher(new String(raw, StandardCharsets.UTF_8)).replaceAll("");

        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Base64.Decoder b64 = Base64.getDecoder();
        List<ParsedKeybox> keyboxes = new ArrayList<ParsedKeybox>();
        int totalCerts = 0;

        List<XmlBlock> kbBlocks = extractTagBlocks(xml, "Keybox");
        for (int b = 0; b < kbBlocks.size(); b++) {
            XmlBlock kbBlock = kbBlocks.get(b);
            String deviceId = readAttr(kbBlock.attrs, "DeviceID");

            List<ParsedKey> keys = new ArrayList<ParsedKey>();
            List<XmlBlock> keyBlocks = extractTagBlocks(kbBlock.body, "Key");
            for (int k = 0; k < keyBlocks.size(); k++) {
                XmlBlock keyBlock = keyBlocks.get(k);
                String alg = readAttr(keyBlock.attrs, "algorithm");
                if (!"ecdsa".equals(alg) && !"rsa".equals(alg)) {
                    continue;
                }
                List<ParsedCert> certs = new ArrayList<ParsedCert>();
                Matcher cm = CERT_PEM_RE.matcher(keyBlock.body);
                while (cm.find()) {
                    String clean = WHITESPACE_RE.matcher(cm.group(1)).replaceAll("");
                    if (clean.isEmpty()) {
                        throw new IOException("empty certificate PEM");
                    }
                    byte[] der = b64.decode(clean);
                    X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
                    String subject = cert.getSubjectX500Principal().getName("RFC2253", DN_OID_MAP);
                    String issuer = cert.getIssuerX500Principal().getName("RFC2253", DN_OID_MAP);
                    String serial = cert.getSerialNumber().toString(16).toLowerCase(Locale.US);
                    long notBefore = cert.getNotBefore().getTime() / 1000L;
                    long notAfter = cert.getNotAfter().getTime() / 1000L;
                    String provisioningJson = decodeProvisioningJson(cert);
                    certs.add(new ParsedCert(subject, issuer, serial, notBefore, notAfter, provisioningJson));
                }
                if (certs.isEmpty()) {
                    throw new IOException("no certificates in " + alg + " key");
                }
                totalCerts += certs.size();
                keys.add(new ParsedKey(alg, certs));
            }
            if (!keys.isEmpty()) {
                keyboxes.add(new ParsedKeybox(deviceId, keys));
            }
        }

        if (keyboxes.isEmpty() || totalCerts == 0) {
            throw new IOException("no keys found");
        }
        return new ParsedFile(path, keyboxes);
    }

    private static List<XmlBlock> extractTagBlocks(String xml, String tagName) throws IOException {
        List<XmlBlock> blocks = new ArrayList<XmlBlock>();
        String openPrefix = "<" + tagName;
        String closePrefix = "</" + tagName;
        int len = xml.length();
        int pos = 0;
        while (pos < len) {
            int start = findTagStart(xml, openPrefix, pos, len);
            if (start < 0) {
                break;
            }
            int afterName = start + openPrefix.length();
            if (afterName >= len) {
                throw new IOException("malformed XML (unclosed " + tagName + ")");
            }
            char quote = 0;
            int tagEnd = -1;
            int i = afterName;
            while (i < len) {
                char c = xml.charAt(i);
                if (quote != 0) {
                    if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '"' || c == '\'') {
                    quote = c;
                } else if (c == '<') {
                    break;
                } else if (c == '>') {
                    tagEnd = i;
                    break;
                }
                i++;
            }
            if (tagEnd < 0) {
                throw new IOException("malformed XML (unclosed " + tagName + ")");
            }
            if (tagEnd > afterName && xml.charAt(tagEnd - 1) == '/') {
                pos = tagEnd + 1;
                continue;
            }
            String attrs = xml.substring(afterName, tagEnd);
            int bodyStart = tagEnd + 1;
            int closeStart = -1;
            int closeEnd = -1;
            int search = bodyStart;
            while (true) {
                int cIdx = xml.indexOf(closePrefix, search);
                if (cIdx < 0) {
                    break;
                }
                int j = cIdx + closePrefix.length();
                while (j < len && isXmlSpace(xml.charAt(j))) {
                    j++;
                }
                if (j < len && xml.charAt(j) == '>') {
                    closeStart = cIdx;
                    closeEnd = j + 1;
                    break;
                }
                search = cIdx + closePrefix.length();
            }
            if (closeStart < 0 || findTagStart(xml, openPrefix, bodyStart, closeStart) >= 0) {
                throw new IOException("malformed XML (unclosed " + tagName + ")");
            }
            blocks.add(new XmlBlock(attrs, xml.substring(bodyStart, closeStart)));
            pos = closeEnd;
        }
        return blocks;
    }

    private static int findTagStart(String xml, String openPrefix, int from, int limit) {
        int pos = from;
        while (pos < limit) {
            int idx = xml.indexOf(openPrefix, pos);
            if (idx < 0 || idx >= limit) {
                return -1;
            }
            int after = idx + openPrefix.length();
            if (after >= limit) {
                return idx;
            }
            char next = xml.charAt(after);
            if (isXmlSpace(next) || next == '>' || next == '/') {
                return idx;
            }
            pos = after;
        }
        return -1;
    }

    private static boolean isXmlSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    private static String readAttr(String attrs, String name) {
        Matcher m = ATTR_TOKEN_RE.matcher(attrs);
        int pos = 0;
        int len = attrs.length();
        while (pos < len) {
            m.region(pos, len);
            if (!m.lookingAt()) {
                break;
            }
            if (name.equals(m.group(1))) {
                String quoted = m.group(2);
                return quoted.substring(1, quoted.length() - 1);
            }
            pos = m.end();
        }
        return null;
    }

    private static byte[] readBounded(InputStream in, int maxBytes, String errMsg) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException(errMsg);
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static void appendJsonString(StringBuilder sb, String s) {
        if (s == null) {
            sb.append("null");
            return;
        }
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') {
                sb.append("\\\"");
            } else if (c == '\\') {
                sb.append("\\\\");
            } else if (c < 0x20 || c > 0x7E) {
                sb.append(String.format(Locale.US, "\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        sb.append('"');
    }

    private static String decodeProvisioningJson(X509Certificate cert) {
        byte[] extn = cert.getExtensionValue(OID_PROVISIONING_INFO);
        if (extn == null || extn.length < 2 || extn[0] != 0x04) {
            return null;
        }
        int lenByte = extn[1] & 0xFF;
        int offset;
        int len;
        if ((lenByte & 0x80) == 0) {
            len = lenByte;
            offset = 2;
        } else {
            int numBytes = lenByte & 0x7F;
            if (numBytes < 1 || numBytes > 4 || 2 + numBytes > extn.length || extn[2] == 0) {
                return null;
            }
            len = 0;
            for (int i = 0; i < numBytes; i++) {
                len = (len << 8) | (extn[2 + i] & 0xFF);
            }
            if (len < 128) {
                return null;
            }
            offset = 2 + numBytes;
        }
        if (len == 0 || offset + len != extn.length) {
            return null;
        }
        try {
            CborReader reader = new CborReader(extn, offset, extn.length);
            StringBuilder sb = new StringBuilder();
            reader.readTopLevelMap(sb);
            if (reader.pos != reader.end) {
                return null;
            }
            return sb.toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static final class CborReader {
        private static final char[] HEX = "0123456789abcdef".toCharArray();
        private final byte[] buf;
        private int pos;
        private final int end;

        CborReader(byte[] buf, int pos, int end) {
            this.buf = buf;
            this.pos = pos;
            this.end = end;
        }

        void readTopLevelMap(StringBuilder sb) {
            if (pos >= end || ((buf[pos] >>> 5) & 0x07) != 5) {
                throw new IllegalArgumentException("expected map");
            }
            readValue(sb, 0);
        }

        private void readValue(StringBuilder sb, int depth) {
            int b = readByte();
            int major = (b >>> 5) & 0x07;
            int ai = b & 0x1F;
            if (major == 0) {
                long u = readUint(ai);
                if (u < 0) {
                    throw new IllegalArgumentException("uint overflow");
                }
                sb.append(u);
            } else if (major == 1) {
                long u = readUint(ai);
                if (u < 0 || u == Long.MAX_VALUE) {
                    throw new IllegalArgumentException("nint overflow");
                }
                sb.append(-1L - u);
            } else if (major == 2) {
                int len = readLength(ai);
                sb.append('"');
                for (int i = 0; i < len; i++) {
                    int v = buf[pos + i] & 0xFF;
                    sb.append(HEX[v >>> 4]).append(HEX[v & 0x0F]);
                }
                pos += len;
                sb.append('"');
            } else if (major == 3) {
                int len = readLength(ai);
                String s = new String(buf, pos, len, StandardCharsets.UTF_8);
                pos += len;
                appendJsonString(sb, s);
            } else if (major == 4) {
                if (depth + 1 > MAX_CBOR_DEPTH) {
                    throw new IllegalArgumentException("depth");
                }
                int count = readLength(ai);
                if (count > end - pos) {
                    throw new IllegalArgumentException("array count");
                }
                sb.append('[');
                for (int i = 0; i < count; i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    readValue(sb, depth + 1);
                }
                sb.append(']');
            } else if (major == 5) {
                if (depth + 1 > MAX_CBOR_DEPTH) {
                    throw new IllegalArgumentException("depth");
                }
                int count = readLength(ai);
                if (count > (end - pos) / 2) {
                    throw new IllegalArgumentException("map count");
                }
                sb.append('{');
                for (int i = 0; i < count; i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    readMapKey(sb);
                    sb.append(':');
                    readValue(sb, depth + 1);
                }
                sb.append('}');
            } else if (major == 7) {
                if (ai == 20) {
                    sb.append("false");
                } else if (ai == 21) {
                    sb.append("true");
                } else if (ai == 22) {
                    sb.append("null");
                } else {
                    throw new IllegalArgumentException("simple");
                }
            } else {
                throw new IllegalArgumentException("major");
            }
        }

        private void readMapKey(StringBuilder sb) {
            int b = readByte();
            int major = (b >>> 5) & 0x07;
            int ai = b & 0x1F;
            if (major == 0) {
                long u = readUint(ai);
                if (u < 0) {
                    throw new IllegalArgumentException("uint key overflow");
                }
                appendJsonString(sb, Long.toString(u));
            } else if (major == 1) {
                long u = readUint(ai);
                if (u < 0 || u == Long.MAX_VALUE) {
                    throw new IllegalArgumentException("nint key overflow");
                }
                appendJsonString(sb, Long.toString(-1L - u));
            } else if (major == 3) {
                int len = readLength(ai);
                String s = new String(buf, pos, len, StandardCharsets.UTF_8);
                pos += len;
                appendJsonString(sb, s);
            } else {
                throw new IllegalArgumentException("map key");
            }
        }

        private int readByte() {
            if (pos >= end) {
                throw new IllegalArgumentException("eof");
            }
            return buf[pos++] & 0xFF;
        }

        private long readUint(int ai) {
            if (ai < 24) {
                return ai;
            }
            if (ai == 24) {
                checkBounds(1);
                return buf[pos++] & 0xFFL;
            }
            if (ai == 25) {
                checkBounds(2);
                long v = ((buf[pos] & 0xFFL) << 8) | (buf[pos + 1] & 0xFFL);
                pos += 2;
                return v;
            }
            if (ai == 26) {
                checkBounds(4);
                long v = ((buf[pos] & 0xFFL) << 24)
                        | ((buf[pos + 1] & 0xFFL) << 16)
                        | ((buf[pos + 2] & 0xFFL) << 8)
                        | (buf[pos + 3] & 0xFFL);
                pos += 4;
                return v;
            }
            if (ai == 27) {
                checkBounds(8);
                long v = 0;
                for (int i = 0; i < 8; i++) {
                    v = (v << 8) | (buf[pos++] & 0xFFL);
                }
                return v;
            }
            throw new IllegalArgumentException("ai");
        }

        private int readLength(int ai) {
            long v = readUint(ai);
            if (v < 0 || v > end - pos) {
                throw new IllegalArgumentException("len");
            }
            return (int) v;
        }

        private void checkBounds(int need) {
            if (need < 0 || need > end - pos) {
                throw new IllegalArgumentException("eof");
            }
        }
    }

    private static String errorText(Throwable e) {
        String msg = e.getMessage();
        return (msg != null && !msg.isEmpty()) ? msg : e.toString();
    }

    private static final class XmlBlock {
        final String attrs;
        final String body;

        XmlBlock(String attrs, String body) {
            this.attrs = attrs;
            this.body = body;
        }
    }

    private static final class ParsedFile {
        final String path;
        final List<ParsedKeybox> keyboxes;

        ParsedFile(String path, List<ParsedKeybox> keyboxes) {
            this.path = path;
            this.keyboxes = keyboxes;
        }
    }

    private static final class ParsedKeybox {
        final String deviceId;
        final List<ParsedKey> keys;

        ParsedKeybox(String deviceId, List<ParsedKey> keys) {
            this.deviceId = deviceId;
            this.keys = keys;
        }
    }

    private static final class ParsedKey {
        final String alg;
        final List<ParsedCert> certs;

        ParsedKey(String alg, List<ParsedCert> certs) {
            this.alg = alg;
            this.certs = certs;
        }
    }

    private static final class ParsedCert {
        final String subject;
        final String issuer;
        final String serial;
        final long notBefore;
        final long notAfter;
        final String provisioningJson;

        ParsedCert(String subject, String issuer, String serial, long notBefore, long notAfter,
                String provisioningJson) {
            this.subject = subject;
            this.issuer = issuer;
            this.serial = serial;
            this.notBefore = notBefore;
            this.notAfter = notAfter;
            this.provisioningJson = provisioningJson;
        }
    }

    private static final class RevocationMatch {
        final String path;
        final String serial;
        final String status;
        final String reason;

        RevocationMatch(String path, String serial, String status, String reason) {
            this.path = path;
            this.serial = serial;
            this.status = status;
            this.reason = reason;
        }
    }

    private static final class FileError {
        final String path;
        final String error;

        FileError(String path, String error) {
            this.path = path;
            this.error = error;
        }
    }

    private static final class RevocationResult {
        final boolean ok;
        final String json;

        RevocationResult(boolean ok, String json) {
            this.ok = ok;
            this.json = json;
        }
    }
}
