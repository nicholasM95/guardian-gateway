package be.nicholasmeyers.guardiangateway.service;

import be.nicholasmeyers.guardiangateway.config.DirectoryPropertiesConfig;
import be.nicholasmeyers.guardiangateway.event.LoadExistingCertificatesDoneEvent;
import be.nicholasmeyers.guardiangateway.https.SniSslContextRegistry;
import be.nicholasmeyers.guardiangateway.repository.CertificateEntity;
import be.nicholasmeyers.guardiangateway.repository.CertificateRepository;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

@Service
public class LoadExistingCertificatesService {

    private static final Logger log = LoggerFactory.getLogger(LoadExistingCertificatesService.class);

    private static final String CERTIFICATE_FILE = "certificate.crt";
    private static final String PRIVATE_KEY_FILE = "private.key";
    private static final byte[] KEY_MATCH_CHALLENGE = "guardian-gateway-key-match".getBytes(StandardCharsets.UTF_8);

    private final DirectoryPropertiesConfig directoryPropertiesConfig;
    private final CertificateRepository certificateRepository;
    private final SniSslContextRegistry sniSslContextRegistry;
    private final ApplicationEventPublisher applicationEventPublisher;

    /**
     * Fingerprint (hash of the certificate + key file content) of the last processed files per domain,
     * used to only reload a domain when its files changed.
     */
    private final Map<String, String> processedFingerprints = new HashMap<>();

    public LoadExistingCertificatesService(DirectoryPropertiesConfig directoryPropertiesConfig,
                                           CertificateRepository certificateRepository,
                                           SniSslContextRegistry sniSslContextRegistry,
                                           ApplicationEventPublisher applicationEventPublisher) {
        this.directoryPropertiesConfig = directoryPropertiesConfig;
        this.certificateRepository = certificateRepository;
        this.sniSslContextRegistry = sniSslContextRegistry;
        this.applicationEventPublisher = applicationEventPublisher;
    }

    public void loadExistingCertificates() {
        log.info("Loading existing certificates");
        reloadCertificates();
        applicationEventPublisher.publishEvent(new LoadExistingCertificatesDoneEvent());
    }

    /**
     * Scans the certificates directory and (re)loads every domain whose certificate or key file changed
     * since the last scan. A certificate is only served after it has been validated; when validation fails
     * the last valid certificate for that domain keeps being served.
     *
     * @return the number of domains for which a new certificate was loaded
     */
    public synchronized int reloadCertificates() {
        int loaded = 0;
        for (String domain : getExistingDomainNames()) {
            if (reloadCertificate(domain)) {
                loaded++;
            }
        }
        return loaded;
    }

    private boolean reloadCertificate(String domain) {
        Path domainDir = Paths.get(directoryPropertiesConfig.certificatesPath(), domain);
        Path certPath = domainDir.resolve(CERTIFICATE_FILE);
        Path keyPath = domainDir.resolve(PRIVATE_KEY_FILE);

        if (!Files.exists(certPath) || !Files.exists(keyPath)) {
            return false;
        }

        try {
            byte[] certBytes = Files.readAllBytes(certPath);
            byte[] keyBytes = Files.readAllBytes(keyPath);

            String fingerprint = fingerprint(certBytes, keyBytes);
            if (fingerprint.equals(processedFingerprints.get(domain))) {
                return false;
            }
            // Remember the files even when they turn out to be invalid, so a broken file is only reported once.
            // A half-written file is retried as soon as its content changes again.
            processedFingerprints.put(domain, fingerprint);

            CertificateEntity certificate = parseCertificate(domain, certBytes, keyBytes);
            sniSslContextRegistry.register(certificate);
            certificateRepository.save(certificate);
            log.info("Loaded certificate and full chain for domain: {}, expires at: {}", domain, certificate.getExpiryDate());
            return true;
        } catch (Exception e) {
            log.warn("Failed to load certificate for domain: {}, keeping the current certificate: {}", domain, e.getMessage());
            return false;
        }
    }

    private List<String> getExistingDomainNames() {
        Path dir = Paths.get(directoryPropertiesConfig.certificatesPath());

        try (Stream<Path> stream = Files.list(dir)) {
            return stream
                    .filter(Files::isDirectory)
                    .map(Path::getFileName)
                    .map(Path::toString)
                    .toList();
        } catch (IOException e) {
            log.error("Error listing certificates", e);
            return List.of();
        }
    }

    private CertificateEntity parseCertificate(String domain, byte[] certBytes, byte[] keyBytes) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> certificateChain;
        try (InputStream certStream = new ByteArrayInputStream(certBytes)) {
            certificateChain = cf.generateCertificates(certStream).stream()
                    .map(cert -> (X509Certificate) cert)
                    .toList();
        }

        if (certificateChain.isEmpty()) {
            throw new IllegalArgumentException("Certificate file is empty or invalid");
        }

        X509Certificate leafCert = certificateChain.getFirst();

        PrivateKey privateKey;
        try (Reader keyReader = new InputStreamReader(new ByteArrayInputStream(keyBytes), StandardCharsets.UTF_8);
             PEMParser pemParser = new PEMParser(keyReader)) {

            Object object = pemParser.readObject();
            if (object == null) throw new IllegalArgumentException("Private key file is empty or invalid");

            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();

            if (object instanceof PEMKeyPair pemKeyPair) {
                PrivateKeyInfo privateKeyInfo = pemKeyPair.getPrivateKeyInfo();
                privateKey = converter.getPrivateKey(privateKeyInfo);
            } else if (object instanceof PrivateKeyInfo privateKeyInfo) {
                privateKey = converter.getPrivateKey(privateKeyInfo);
            } else {
                throw new IllegalArgumentException("Unsupported key format: " + object.getClass());
            }
        }

        verifyKeyMatchesCertificate(privateKey, leafCert);

        KeyPair keyPair = new KeyPair(leafCert.getPublicKey(), privateKey);

        return new CertificateEntity(
                domain,
                leafCert,
                keyPair,
                certificateChain,
                leafCert.getNotAfter().toInstant()
        );
    }

    private static void verifyKeyMatchesCertificate(PrivateKey privateKey, X509Certificate certificate) throws GeneralSecurityException {
        String signatureAlgorithm = switch (privateKey.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC", "ECDSA" -> "SHA256withECDSA";
            case "EdDSA", "Ed25519", "Ed448" -> "EdDSA";
            default -> null;
        };
        if (signatureAlgorithm == null) {
            log.debug("Skipping key match check for unsupported key algorithm: {}", privateKey.getAlgorithm());
            return;
        }

        Signature signer = Signature.getInstance(signatureAlgorithm);
        signer.initSign(privateKey);
        signer.update(KEY_MATCH_CHALLENGE);
        byte[] signature = signer.sign();

        Signature verifier = Signature.getInstance(signatureAlgorithm);
        verifier.initVerify(certificate.getPublicKey());
        verifier.update(KEY_MATCH_CHALLENGE);
        if (!verifier.verify(signature)) {
            throw new IllegalArgumentException("Private key does not match the certificate");
        }
    }

    private static String fingerprint(byte[] certBytes, byte[] keyBytes) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(certBytes);
        digest.update((byte) 0);
        digest.update(keyBytes);
        return HexFormat.of().formatHex(digest.digest());
    }
}
