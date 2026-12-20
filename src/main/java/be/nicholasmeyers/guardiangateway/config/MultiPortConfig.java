package be.nicholasmeyers.guardiangateway.config;

import be.nicholasmeyers.guardiangateway.https.SniSslContextRegistry;
import io.netty.handler.ssl.SniHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.reactor.netty.NettyReactiveWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.http.server.reactive.HttpHandler;
import org.springframework.http.server.reactive.ReactorHttpHandlerAdapter;
import reactor.netty.DisposableServer;
import reactor.netty.http.server.HttpServer;

import java.time.Duration;

@Configuration
public class MultiPortConfig {

    private static final Logger log = LoggerFactory.getLogger(MultiPortConfig.class);

    private final SniSslContextRegistry sniSslContextRegistry;
    private final HttpHandler httpHandler;
    private DisposableServer httpsServer;

    public MultiPortConfig(SniSslContextRegistry sniSslContextRegistry, HttpHandler httpHandler) {
        this.sniSslContextRegistry = sniSslContextRegistry;
        this.httpHandler = httpHandler;
    }

    @Bean
    @Primary
    public NettyReactiveWebServerFactory httpServerFactory() {
        NettyReactiveWebServerFactory factory = new NettyReactiveWebServerFactory();
        factory.setPort(80);
        return factory;
    }

    public synchronized void startHttpsServer() {
        if (isHttpsServerRunning()) return;

        log.info("Starting HTTPS server on port 443...");

        // Every new handshake resolves against the latest SNI mapping, so renewed certificates
        // are served without rebinding the server.
        httpsServer = HttpServer.create()
                .port(443)
                .doOnChannelInit((observer, channel, remoteAddress) -> {
                    channel.pipeline().addFirst(new SniLoggingHandler());
                    channel.pipeline().addFirst(new SniHandler(sniSslContextRegistry));
                })
                .handle(new ReactorHttpHandlerAdapter(httpHandler))
                .bindNow();
    }

    public synchronized void stopHttpsServer() {
        if (!isHttpsServerRunning()) return;

        log.info("Stopping HTTPS server on port 443...");
        httpsServer.disposeNow(Duration.ofSeconds(10));
        httpsServer = null;
    }

    public synchronized boolean isHttpsServerRunning() {
        return httpsServer != null && !httpsServer.isDisposed();
    }
}
