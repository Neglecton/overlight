package com.suhoan.overlight.cert;

import io.vertx.core.json.JsonObject;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import com.suhoan.overlight.TlsMaterial;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.net.IDN;
import java.net.InetAddress;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.security.interfaces.EdECPrivateKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** 上传、重启和 ACME 下载的证书走同一套校验，交给代理的私钥统一为 PKCS#8。 */
record CertificateBundle(TlsMaterial material, List<String> domains, long validFrom, long expiresAt) {
    private static final Base64.Encoder PEM = Base64.getMimeEncoder(64, new byte[]{'\n'});

    static CertificateBundle read(String id, JsonObject input, Instant now) {
        char[] password = input.getString("password", "").toCharArray();
        String p12 = input.getString("p12", "");
        List<X509Certificate> chain = new ArrayList<>();
        PrivateKey key;
        try {
            if (p12.isBlank()) {
                try (var parser = new PEMParser(new StringReader(input.getString("chainPem", "")))) {
                    var converter = new JcaX509CertificateConverter();
                    for (Object obj; (obj = parser.readObject()) != null; ) {
                        chain.add(converter.getCertificate((X509CertificateHolder) obj));
                    }
                }
                key = readKey(input.getString("keyPem", ""), password);
            } else {
                var store = KeyStore.getInstance("PKCS12");
                var bytes = Base64.getDecoder().decode(p12.replaceAll("\\s", ""));
                store.load(new ByteArrayInputStream(bytes), password);
                String alias = null;
                for (var names = store.aliases(); names.hasMoreElements(); ) {
                    String candidate = names.nextElement();
                    if (!store.entryInstanceOf(candidate, KeyStore.PrivateKeyEntry.class)) continue;
                    if (alias != null) throw new GeneralSecurityException();
                    alias = candidate;
                }
                if (alias == null) throw new GeneralSecurityException();
                key = (PrivateKey) store.getKey(alias, password);
                for (var cert : store.getCertificateChain(alias)) chain.add((X509Certificate) cert);
            }
        } catch (Exception invalid) {
            throw new IllegalArgumentException(p12.isBlank() ? "无法读取 PEM，请检查证书链、私钥和口令。"
                    : "无法读取 PKCS#12，请检查口令并确保文件只含一份私钥及对应证书链。");
        } finally {
            Arrays.fill(password, '\0');
        }
        return verify(id, chain, key, now);
    }

    private static PrivateKey readKey(String pem, char[] password) throws Exception {
        try (var parser = new PEMParser(new StringReader(pem))) {
            Object obj = parser.readObject();
            if (parser.readObject() != null) throw new GeneralSecurityException();
            PrivateKeyInfo info = switch (obj) {
                case PrivateKeyInfo pkcs8 -> pkcs8;
                case PEMKeyPair pair -> pair.getPrivateKeyInfo();
                case PEMEncryptedKeyPair pair -> pair.decryptKeyPair(new JcePEMDecryptorProviderBuilder()
                        .setProvider(new BouncyCastleProvider()).build(password)).getPrivateKeyInfo();
                case PKCS8EncryptedPrivateKeyInfo encrypted -> encrypted.decryptPrivateKeyInfo(
                        new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider(new BouncyCastleProvider()).build(password));
                default -> throw new GeneralSecurityException();
            };
            return new JcaPEMKeyConverter().getPrivateKey(info);
        }
    }

    static CertificateBundle verify(String id, List<X509Certificate> chain, PrivateKey key, Instant now) {
        if (chain.isEmpty()) throw new IllegalArgumentException("请提供以服务器证书开头的证书链。");
        var leaf = chain.getFirst();
        long from = leaf.getNotBefore().getTime();
        long until = leaf.getNotAfter().getTime();
        StringBuilder pem = new StringBuilder();
        try {
            Date at = Date.from(now);
            for (var cert : chain) {
                cert.checkValidity(at);
                from = Math.max(from, cert.getNotBefore().getTime());
                until = Math.min(until, cert.getNotAfter().getTime());
                pem.append(encode("CERTIFICATE", cert.getEncoded()));
            }
            // 服务端链通常省略根证书。验证所提供的路径，允许本地自签，客户端信任由其信任库决定。
            var last = chain.getLast();
            if (last.getIssuerX500Principal().equals(last.getSubjectX500Principal())) last.verify(last.getPublicKey());
            if (chain.size() > 1) {
                var usage = last.getKeyUsage();
                if (last.getBasicConstraints() < chain.size() - 2 || (usage != null && !usage[5])) {
                    throw new GeneralSecurityException();
                }
                var path = CertificateFactory.getInstance("X.509").generateCertPath(chain.subList(0, chain.size() - 1));
                var params = new PKIXParameters(Set.of(new TrustAnchor(last, null)));
                params.setRevocationEnabled(false);
                params.setDate(at);
                CertPathValidator.getInstance("PKIX").validate(path, params);
            }
            var eku = leaf.getExtendedKeyUsage();
            var usage = leaf.getKeyUsage();
            if ((eku != null && !eku.contains("1.3.6.1.5.5.7.3.1") && !eku.contains("2.5.29.37.0"))
                    || (usage != null && !usage[0] && !usage[2])) throw new GeneralSecurityException();
        } catch (CertificateExpiredException expired) {
            throw new IllegalArgumentException("证书链中有证书已过期，请更换证书。");
        } catch (CertificateNotYetValidException early) {
            throw new IllegalArgumentException("证书尚未生效，请检查有效期和系统时间。");
        } catch (GeneralSecurityException invalid) {
            throw new IllegalArgumentException("证书链校验失败，请检查证书用途、签名和中间证书顺序。");
        }
        try {
            String algorithm = switch (key.getAlgorithm()) {
                case "RSA" -> "SHA256withRSA";
                case "EC", "ECDSA" -> "SHA256withECDSA";
                case "EdDSA" -> ((EdECPrivateKey) key).getParams().getName();
                case "Ed25519", "Ed448" -> key.getAlgorithm();
                default -> throw new GeneralSecurityException();
            };
            var signature = Signature.getInstance(algorithm);
            signature.initSign(key);
            signature.update(leaf.getEncoded());
            byte[] proof = signature.sign();
            signature.initVerify(leaf.getPublicKey());
            signature.update(leaf.getEncoded());
            if (!signature.verify(proof)) throw new GeneralSecurityException();
        } catch (GeneralSecurityException invalid) {
            throw new IllegalArgumentException("证书和私钥不匹配，或密钥算法不受支持。");
        }
        var names = new LinkedHashSet<String>();
        try {
            var san = leaf.getSubjectAlternativeNames();
            if (san != null) for (var entry : san) {
                if (entry.get(0).equals(2)) names.add(dnsName((String) entry.get(1)));
                if (entry.get(0).equals(7)) names.add(InetAddress.ofLiteral((String) entry.get(1)).getHostAddress());
            }
        } catch (GeneralSecurityException | IllegalArgumentException invalid) {
            throw new IllegalArgumentException("证书 SAN 中的域名或 IP 地址格式不正确。");
        }
        if (names.isEmpty()) throw new IllegalArgumentException("证书 SAN 中没有可用的域名或 IP 地址。");
        var material = new TlsMaterial(id, pem.toString(), encode("PRIVATE KEY", key.getEncoded()));
        return new CertificateBundle(material, List.copyOf(names), from, until);
    }

    static String dnsName(String value) {
        String prefix = value.startsWith("*.") ? "*." : "";
        String ascii;
        try {
            ascii = IDN.toASCII(value.substring(prefix.length()), IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("域名格式不正确，请检查域名及通配符位置。");
        }
        if (ascii.endsWith(".")) ascii = ascii.substring(0, ascii.length() - 1);
        if (ascii.isEmpty() || ascii.matches("[0-9.]+") || prefix.length() + ascii.length() > 253) {
            throw new IllegalArgumentException("请输入有效的 DNS 域名。");
        }
        return prefix + ascii;
    }

    private static String encode(String type, byte[] data) {
        return "-----BEGIN " + type + "-----\n" + PEM.encodeToString(data) + "\n-----END " + type + "-----\n";
    }
}
