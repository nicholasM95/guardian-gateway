package be.nicholasmeyers.guardiangateway.service;

import be.nicholasmeyers.guardiangateway.config.DirectoryPropertiesConfig;
import be.nicholasmeyers.guardiangateway.https.SniSslContextRegistry;
import be.nicholasmeyers.guardiangateway.repository.CertificateEntity;
import be.nicholasmeyers.guardiangateway.repository.CertificateMapRepository;
import io.netty.handler.ssl.SniHandler;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import reactor.netty.DisposableServer;
import reactor.netty.tcp.TcpServer;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class LoadExistingCertificatesServiceTest {

    @TempDir
    Path certificatesDir;

    private final List<Object> publishedEvents = new ArrayList<>();
    private final List<SelfSignedCertificate> generatedCertificates = new ArrayList<>();

    private CertificateMapRepository certificateRepository;
    private LoadExistingCertificatesService service;
    private DisposableServer httpsServer;

    @BeforeEach
    void setUp() {
        certificateRepository = new CertificateMapRepository();
        SniSslContextRegistry registry = new SniSslContextRegistry();
        service = new LoadExistingCertificatesService(
                new DirectoryPropertiesConfig(certificatesDir.toString()),
                certificateRepository,
                registry,
                publishedEvents::add
        );

        // Same SNI setup as the HTTPS server in MultiPortConfig, bound once for the whole test.
        httpsServer = TcpServer.create()
                .host("127.0.0.1")
                .port(0)
                .doOnChannelInit((observer, channel, remoteAddress) -> channel.pipeline().addFirst(new SniHandler(registry)))
                // Reactor Netty disables auto-read until a handler subscribes to the inbound data;
                // without one the ClientHello is never read and SniHandler times out.
                .handle((inbound, _) -> inbound.receive().then())
                .bindNow();
    }

    @AfterEach
    void tearDown() {
        httpsServer.disposeNow();
        generatedCertificates.forEach(SelfSignedCertificate::delete);
    }

    @Test
    void loadExistingCertificates_servesCertificatesFoundAtStartup() throws Exception {
        SelfSignedCertificate certificate = generate("example.com", 30);
        writeCertificate("example.com", certificate);

        service.loadExistingCertificates();

        assertThat(publishedEvents).hasSize(1);
        assertThat(handshake("example.com").getSerialNumber()).isEqualTo(certificate.cert().getSerialNumber());
    }

    @Test
    void reloadCertificates_servesRenewedCertificateForExistingDomain() throws Exception {
        SelfSignedCertificate original = generate("example.com", 30);
        writeCertificate("example.com", original);
        service.loadExistingCertificates();
        assertThat(handshake("example.com").getSerialNumber()).isEqualTo(original.cert().getSerialNumber());

        SelfSignedCertificate renewed = generate("example.com", 90);
        writeCertificate("example.com", renewed);
        int reloaded = service.reloadCertificates();

        assertThat(reloaded).isEqualTo(1);
        X509Certificate served = handshake("example.com");
        assertThat(served.getSerialNumber()).isEqualTo(renewed.cert().getSerialNumber());
        assertThat(served.getNotAfter()).isEqualTo(renewed.cert().getNotAfter());
        assertThat(certificateRepository.findAll())
                .singleElement()
                .extracting(CertificateEntity::getExpiryDate)
                .isEqualTo(renewed.cert().getNotAfter().toInstant());
    }

    @Test
    void reloadCertificates_servesCertificateForDomainAddedAtRuntime() throws Exception {
        service.loadExistingCertificates();
        X509Certificate dummy = handshake("new.example.com");

        SelfSignedCertificate certificate = generate("new.example.com", 30);
        writeCertificate("new.example.com", certificate);
        int reloaded = service.reloadCertificates();

        assertThat(reloaded).isEqualTo(1);
        assertThat(handshake("new.example.com").getSerialNumber())
                .isEqualTo(certificate.cert().getSerialNumber())
                .isNotEqualTo(dummy.getSerialNumber());
    }

    @Test
    void reloadCertificates_fallsBackToDummyCertificateForUnknownDomain() throws Exception {
        SelfSignedCertificate certificate = generate("example.com", 30);
        writeCertificate("example.com", certificate);
        service.loadExistingCertificates();

        X509Certificate served = handshake("unknown.org");

        assertThat(served.getSerialNumber()).isNotEqualTo(certificate.cert().getSerialNumber());
        assertThat(served.getSubjectX500Principal().getName()).contains("CN=localhost");
    }

    @Test
    void reloadCertificates_servesWildcardCertificateForSubdomains() throws Exception {
        SelfSignedCertificate certificate = generate("*.example.com", 30);
        writeCertificate("*.example.com", certificate);

        service.loadExistingCertificates();

        assertThat(handshake("api.example.com").getSerialNumber()).isEqualTo(certificate.cert().getSerialNumber());
    }

    @Test
    void reloadCertificates_keepsCurrentCertificateWhenRenewedCertificateIsInvalid() throws Exception {
        SelfSignedCertificate original = generate("example.com", 30);
        writeCertificate("example.com", original);
        service.loadExistingCertificates();

        Path domainDir = certificatesDir.resolve("example.com");
        Files.writeString(domainDir.resolve("certificate.crt"), "-----BEGIN CERTIFICATE-----\nMIIB", StandardCharsets.US_ASCII);
        int reloaded = service.reloadCertificates();

        assertThat(reloaded).isZero();
        assertThat(handshake("example.com").getSerialNumber()).isEqualTo(original.cert().getSerialNumber());
    }

    @Test
    void reloadCertificates_keepsCurrentCertificateWhenKeyDoesNotMatch() throws Exception {
        SelfSignedCertificate original = generate("example.com", 30);
        writeCertificate("example.com", original);
        service.loadExistingCertificates();

        SelfSignedCertificate renewed = generate("example.com", 90);
        SelfSignedCertificate other = generate("example.com", 90);
        Path domainDir = certificatesDir.resolve("example.com");
        Files.copy(renewed.certificate().toPath(), domainDir.resolve("certificate.crt"), StandardCopyOption.REPLACE_EXISTING);
        Files.copy(other.privateKey().toPath(), domainDir.resolve("private.key"), StandardCopyOption.REPLACE_EXISTING);
        int reloaded = service.reloadCertificates();

        assertThat(reloaded).isZero();
        assertThat(handshake("example.com").getSerialNumber()).isEqualTo(original.cert().getSerialNumber());
    }

    @Test
    void reloadCertificates_skipsUnchangedCertificates() throws Exception {
        writeCertificate("example.com", generate("example.com", 30));
        service.loadExistingCertificates();

        assertThat(service.reloadCertificates()).isZero();
    }

    private SelfSignedCertificate generate(String fqdn, int validDays) throws Exception {
        Instant now = Instant.now();
        SelfSignedCertificate certificate = new SelfSignedCertificate(
                fqdn,
                Date.from(now.minus(1, ChronoUnit.DAYS)),
                Date.from(now.plus(validDays, ChronoUnit.DAYS))
        );
        generatedCertificates.add(certificate);
        return certificate;
    }

    private void writeCertificate(String domain, SelfSignedCertificate certificate) throws IOException {
        Path domainDir = Files.createDirectories(certificatesDir.resolve(domain));
        Files.copy(certificate.certificate().toPath(), domainDir.resolve("certificate.crt"), StandardCopyOption.REPLACE_EXISTING);
        Files.copy(certificate.privateKey().toPath(), domainDir.resolve("private.key"), StandardCopyOption.REPLACE_EXISTING);
    }

    private X509Certificate handshake(String hostname) throws Exception {
        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, new TrustManager[]{new TrustAllTrustManager()}, null);

        try (SSLSocket socket = (SSLSocket) sslContext.getSocketFactory().createSocket("127.0.0.1", httpsServer.port())) {
            SSLParameters parameters = socket.getSSLParameters();
            parameters.setServerNames(List.of(new SNIHostName(hostname)));
            socket.setSSLParameters(parameters);
            socket.startHandshake();
            return (X509Certificate) socket.getSession().getPeerCertificates()[0];
        }
    }

    private static final class TrustAllTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
