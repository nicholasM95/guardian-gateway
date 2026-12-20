package be.nicholasmeyers.guardiangateway.https;

import be.nicholasmeyers.guardiangateway.repository.CertificateEntity;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.util.DomainWildcardMappingBuilder;
import io.netty.util.Mapping;
import org.springframework.stereotype.Component;

import javax.net.ssl.SSLException;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Holds the SNI mapping (domain -> {@link SslContext}) used by the HTTPS server.
 * <p>
 * The mapping is swapped atomically whenever a certificate is registered, so every new TLS handshake
 * resolves against the latest certificates without rebinding the server. Domains without a certificate
 * fall back to the dummy certificate.
 */
@Component
public class SniSslContextRegistry implements Mapping<String, SslContext> {

    private final SslContext defaultSslContext;
    private final AtomicReference<Mapping<String, SslContext>> currentMapping = new AtomicReference<>();
    private Map<String, SslContext> sslContexts = Map.of();

    public SniSslContextRegistry() {
        this.defaultSslContext = DummySslContextGenerator.create();
        this.currentMapping.set(buildMapping(sslContexts));
    }

    /**
     * Builds an {@link SslContext} for the given certificate and makes it available for new handshakes.
     * When building the context fails, the current mapping is left untouched.
     */
    public synchronized void register(CertificateEntity certificate) throws SSLException {
        SslContext sslContext = SslContextBuilder
                .forServer(certificate.getKeyPair().getPrivate(), certificate.getCertificateChain().toArray(new X509Certificate[0]))
                .build();
        Map<String, SslContext> updatedSslContexts = new HashMap<>(sslContexts);
        updatedSslContexts.put(certificate.getDomain(), sslContext);
        Mapping<String, SslContext> updatedMapping = buildMapping(updatedSslContexts);

        sslContexts = updatedSslContexts;
        currentMapping.set(updatedMapping);
    }

    @Override
    public SslContext map(String hostname) {
        return currentMapping.get().map(hostname);
    }

    public SslContext getDefaultSslContext() {
        return defaultSslContext;
    }

    private Mapping<String, SslContext> buildMapping(Map<String, SslContext> contexts) {
        DomainWildcardMappingBuilder<SslContext> mappingBuilder = new DomainWildcardMappingBuilder<>(defaultSslContext);
        contexts.forEach(mappingBuilder::add);
        return mappingBuilder.build();
    }
}
