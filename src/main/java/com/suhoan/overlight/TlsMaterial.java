package com.suhoan.overlight;

import java.io.ByteArrayInputStream;
import java.net.IDN;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Locale;

public record TlsMaterial(String id, String chainPem, String keyPem) {
    private X509Certificate leaf() throws CertificateException {
        var input = new ByteArrayInputStream(chainPem.getBytes(StandardCharsets.US_ASCII));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
    }

    public boolean valid() {
        try {
            leaf().checkValidity();
            return true;
        } catch (CertificateException invalid) {
            return false;
        }
    }

    public boolean matches(String domain) {
        if (domain == null || domain.isBlank() || domain.equals("*")) return true;
        try {
            var names = leaf().getSubjectAlternativeNames();
            if (names == null) return false;
            for (var name : names) {
                if (!(name.get(1) instanceof String value)) continue;
                if (name.getFirst().equals(7)) {
                    if (domain.matches("[0-9a-fA-F:.]+") && (domain.contains(":") || domain.matches("[0-9.]+"))
                            && InetAddress.ofLiteral(domain).equals(InetAddress.ofLiteral(value))) return true;
                } else if (name.getFirst().equals(2) && !domain.contains(":")) {
                    String host = normalize(domain);
                    String subject = normalize(value);
                    if (subject.equals(host)) return true;
                    int dot = host.indexOf('.');
                    if (subject.startsWith("*.") && dot > 0 && subject.substring(1).equals(host.substring(dot))) return true;
                }
            }
        } catch (CertificateException | IllegalArgumentException invalid) {
            return false;
        }
        return false;
    }

    private static String normalize(String name) {
        String prefix = name.startsWith("*.") ? "*." : "";
        return prefix + IDN.toASCII(name.substring(prefix.length()), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
    }

    @Override public String toString() {
        return "TlsMaterial[" + id + "]";
    }
}
