package com.rkpscope.kbtool;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.util.Locale;

/** The keybox tasks that rely on Android's TLS stack and key generators. */
public final class Main {

    private static final int MAX_STATUS_BYTES = 4 * 1024 * 1024;
    private static final int HTTP_CONNECT_TIMEOUT_MS = 8000;
    private static final int HTTP_READ_TIMEOUT_MS = 12000;
    private static final String DEFAULT_STATUS_URL = "https://android.googleapis.com/attestation/status";

    private Main() {}

    public static void main(String[] args) {
        try {
            if (args.length == 2 && "gen-strongbox".equals(args[0]) && !args[1].isEmpty()) {
                StrongBoxGenerator.writeKeybox(args[1]);
            } else if (args.length == 1 && "fetch-status".equals(args[0])) {
                byte[] body = fetchStatus();
                System.out.write(body, 0, body.length);
                if (System.out.checkError()) {
                    throw new IOException("could not write the status list");
                }
            } else {
                System.err.println("usage: com.rkpscope.kbtool.Main <gen-strongbox <out>|fetch-status>");
                System.exit(2);
            }
        } catch (Exception e) {
            System.err.println("kbtool failed: " + errorText(e));
            System.exit(1);
        }
    }

    private static byte[] fetchStatus() throws IOException {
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
                    return readBounded(in, MAX_STATUS_BYTES, "status response exceeds 4 MB");
                }
            } finally {
                http.disconnect();
            }
        }
        try (InputStream in = conn.getInputStream()) {
            return readBounded(in, MAX_STATUS_BYTES, "status response exceeds 4 MB");
        }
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

    private static String errorText(Throwable e) {
        String msg = e.getMessage();
        return (msg != null && !msg.isEmpty()) ? msg : e.toString();
    }
}
