package com.suhoan.overlight;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;

public final class TestCertificates {
    private TestCertificates() {}

    public static TlsMaterial create(String id, String... domains) throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        var pair = generator.generateKeyPair();
        var subject = new X500Name("CN=Overlight Test");
        var now = Instant.now();
        var cert = new JcaX509v3CertificateBuilder(subject, BigInteger.valueOf(now.toEpochMilli()),
                Date.from(now.minusSeconds(300)), Date.from(now.plusSeconds(86400 * 90)), subject, pair.getPublic());
        var names = Arrays.stream(domains).map(domain -> new GeneralName(
                domain.contains(":") || domain.matches("[0-9.]+") ? GeneralName.iPAddress : GeneralName.dNSName, domain))
                .toArray(GeneralName[]::new);
        cert.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
        var signed = cert.build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()));
        return new TlsMaterial(id, pem("CERTIFICATE", signed.getEncoded()), pem("PRIVATE KEY", pair.getPrivate().getEncoded()));
    }

    private static String pem(String type, byte[] bytes) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(bytes)
                + "\n-----END " + type + "-----\n";
    }
}
