package be.nicholasmeyers.guardiangateway.security.blocklist;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class BlocklistRefreshTest {

    private final Map<String, String> bodies = new ConcurrentHashMap<>();
    private final AtomicInteger requests = new AtomicInteger();
    private final BlocklistDownloader downloader = new BlocklistDownloader(WebClient.builder());
    private volatile int status = 200;
    private volatile String receivedKey;
    private HttpServer server;
    private String url;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            receivedKey = exchange.getRequestHeaders().getFirst("Key");
            byte[] body = bodies.getOrDefault(exchange.getRequestURI().getPath(), "").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        url = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void loadsSpamhausAndKeepsPreviousListOnFailure() {
        bodies.put("/drop_v4.json", """
                {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
                {"type":"metadata","timestamp":1797953204,"records":1}
                """);
        bodies.put("/drop_v6.json", """
                {"cidr":"2001:678:738::/48","sblid":"SBL1","rir":"ripencc"}
                {"type":"metadata","timestamp":1797953204,"records":1}
                """);
        SpamhausBlocklist blocklist = new SpamhausBlocklist(downloader, JsonMapper.builder().build(), true, url);

        blocklist.refresh().block();
        assertThat(blocklist.contains(InetAddress.ofLiteral("1.10.20.1"))).isTrue();
        assertThat(blocklist.contains(InetAddress.ofLiteral("2001:678:738::1"))).isTrue();
        assertThat(blocklist.contains(InetAddress.ofLiteral("8.8.8.8"))).isFalse();

        bodies.put("/drop_v4.json", "<html>maintenance</html>");
        blocklist.refresh().block();
        assertThat(blocklist.contains(InetAddress.ofLiteral("1.10.20.1"))).isTrue();
    }

    @Test
    void doesNotDownloadSpamhausWhenDisabled() {
        new SpamhausBlocklist(downloader, JsonMapper.builder().build(), false, url).refresh().block();

        assertThat(requests).hasValue(0);
    }

    @Test
    void loadsAbuseIpDbAndKeepsPreviousListWhenDailyLimitIsReached() {
        bodies.put("/blacklist", "192.241.211.135\n2001:470:1:332::7\n");
        AbuseIpDbBlocklist blocklist = new AbuseIpDbBlocklist(downloader, url + "/blacklist", "secret");

        blocklist.refresh().block();
        assertThat(receivedKey).isEqualTo("secret");
        assertThat(blocklist.contains(InetAddress.ofLiteral("192.241.211.135"))).isTrue();
        assertThat(blocklist.contains(InetAddress.ofLiteral("2001:470:1:332::7"))).isTrue();

        status = 429;
        blocklist.refresh().block();
        assertThat(requests).hasValue(2);
        assertThat(blocklist.contains(InetAddress.ofLiteral("192.241.211.135"))).isTrue();
    }

    @Test
    void doesNotDownloadAbuseIpDbWithoutApiKey() {
        new AbuseIpDbBlocklist(downloader, url + "/blacklist", "").refresh().block();

        assertThat(requests).hasValue(0);
    }
}
