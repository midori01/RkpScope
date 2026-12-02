package com.rkpscope.kbtool;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class JsonParser {

    static final class DuplicateKeyException extends IOException {
        DuplicateKeyException(String message) {
            super(message);
        }
    }

    private static final int MAX_DEPTH = 32;

    private final String src;
    private int pos;
    private int depth;

    private JsonParser(String src) {
        this.src = src;
    }

    static Object parse(String s) throws IOException {
        JsonParser p = new JsonParser(s);
        p.skipWs();
        Object val = p.parseValue();
        p.skipWs();
        if (p.pos != p.src.length()) {
            throw new IOException("unexpected trailing content in JSON");
        }
        return val;
    }

    private void skipWs() {
        while (pos < src.length()) {
            char c = src.charAt(pos);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                pos++;
            } else {
                break;
            }
        }
    }

    private Object parseValue() throws IOException {
        if (pos >= src.length()) {
            throw new IOException("unexpected end of JSON");
        }
        char c = src.charAt(pos);
        if (c == '{') {
            return parseObject();
        }
        if (c == '[') {
            return parseArray();
        }
        if (c == '"') {
            return parseString();
        }
        if (c == 't') {
            return expectLiteral("true", Boolean.TRUE);
        }
        if (c == 'f') {
            return expectLiteral("false", Boolean.FALSE);
        }
        if (c == 'n') {
            return expectLiteral("null", null);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parseNumber();
        }
        throw new IOException("unexpected character in JSON");
    }

    private Map<String, Object> parseObject() throws IOException {
        if (++depth > MAX_DEPTH) {
            throw new IOException("JSON depth exceeds " + MAX_DEPTH);
        }
        pos++;
        skipWs();
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        if (pos < src.length() && src.charAt(pos) == '}') {
            pos++;
            depth--;
            return map;
        }
        while (true) {
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != '"') {
                throw new IOException("expected string key in JSON object");
            }
            String key = parseString();
            if (map.containsKey(key)) {
                throw new DuplicateKeyException("duplicate key in JSON object");
            }
            skipWs();
            if (pos >= src.length() || src.charAt(pos) != ':') {
                throw new IOException("expected ':' in JSON object");
            }
            pos++;
            skipWs();
            map.put(key, parseValue());
            skipWs();
            if (pos >= src.length()) {
                throw new IOException("unterminated JSON object");
            }
            char sep = src.charAt(pos++);
            if (sep == '}') {
                break;
            }
            if (sep != ',') {
                throw new IOException("expected ',' or '}' in JSON object");
            }
        }
        depth--;
        return map;
    }

    private List<Object> parseArray() throws IOException {
        if (++depth > MAX_DEPTH) {
            throw new IOException("JSON depth exceeds " + MAX_DEPTH);
        }
        pos++;
        skipWs();
        List<Object> list = new ArrayList<Object>();
        if (pos < src.length() && src.charAt(pos) == ']') {
            pos++;
            depth--;
            return list;
        }
        while (true) {
            skipWs();
            list.add(parseValue());
            skipWs();
            if (pos >= src.length()) {
                throw new IOException("unterminated JSON array");
            }
            char sep = src.charAt(pos++);
            if (sep == ']') {
                break;
            }
            if (sep != ',') {
                throw new IOException("expected ',' or ']' in JSON array");
            }
        }
        depth--;
        return list;
    }

    private String parseString() throws IOException {
        pos++;
        StringBuilder sb = new StringBuilder();
        while (pos < src.length()) {
            char c = src.charAt(pos++);
            if (c == '"') {
                return sb.toString();
            }
            if (c < 0x20) {
                throw new IOException("unescaped control character in JSON string");
            }
            if (c == '\\') {
                if (pos >= src.length()) {
                    throw new IOException("unterminated escape in JSON string");
                }
                char esc = src.charAt(pos++);
                switch (esc) {
                    case '"': sb.append('"'); break;
                    case '\\': sb.append('\\'); break;
                    case '/': sb.append('/'); break;
                    case 'b': sb.append('\b'); break;
                    case 'f': sb.append('\f'); break;
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u':
                        if (pos + 4 > src.length()) {
                            throw new IOException("truncated unicode escape in JSON string");
                        }
                        int code = 0;
                        for (int i = 0; i < 4; i++) {
                            int d = hexDigit(src.charAt(pos++));
                            if (d < 0) {
                                throw new IOException("invalid unicode escape in JSON string");
                            }
                            code = (code << 4) | d;
                        }
                        sb.append((char) code);
                        break;
                    default:
                        throw new IOException("invalid escape in JSON string");
                }
            } else {
                sb.append(c);
            }
        }
        throw new IOException("unterminated JSON string");
    }

    private static int hexDigit(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    private Object expectLiteral(String lit, Object val) throws IOException {
        if (!src.startsWith(lit, pos)) {
            throw new IOException("invalid JSON literal");
        }
        pos += lit.length();
        return val;
    }

    private Double parseNumber() throws IOException {
        int start = pos;
        if (src.charAt(pos) == '-') {
            pos++;
        }
        if (pos >= src.length()) {
            throw new IOException("invalid JSON number");
        }
        char d0 = src.charAt(pos++);
        if (d0 >= '1' && d0 <= '9') {
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
        } else if (d0 != '0') {
            throw new IOException("invalid JSON number");
        }
        if (pos < src.length() && src.charAt(pos) == '.') {
            pos++;
            int fracStart = pos;
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
            if (pos == fracStart) {
                throw new IOException("invalid JSON number");
            }
        }
        if (pos < src.length() && (src.charAt(pos) == 'e' || src.charAt(pos) == 'E')) {
            pos++;
            if (pos < src.length() && (src.charAt(pos) == '+' || src.charAt(pos) == '-')) {
                pos++;
            }
            int expStart = pos;
            while (pos < src.length() && src.charAt(pos) >= '0' && src.charAt(pos) <= '9') {
                pos++;
            }
            if (pos == expStart) {
                throw new IOException("invalid JSON number");
            }
        }
        return Double.valueOf(src.substring(start, pos));
    }
}
