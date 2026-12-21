package be.nicholasmeyers.guardiangateway.security.rule;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class LocalClientRuleTest {

    private final AtomicBoolean forwarded = new AtomicBoolean();

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.10.145",
            "169.254.1.1", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:192.168.1.1"})
    void blocksLocalClients(String ip) {
        MockServerWebExchange exchange = filter(ip, null);

        assertThat(forwarded).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(exchange.getAttributes()).containsEntry("status", "BLOCKED")
                .containsEntry("blocked_by", "LOCAL_CLIENT");
    }

    @ParameterizedTest
    @ValueSource(strings = {"8.8.8.8", "172.15.0.1", "172.32.0.1", "192.169.0.1", "2001:4860:4860::8888"})
    void allowsPublicClients(String ip) {
        MockServerWebExchange exchange = filter(ip, null);

        assertThat(forwarded).isTrue();
        assertThat(exchange.getAttributes()).doesNotContainKey("blocked_by");
    }

    @Test
    void ignoresXForwardedFor() {
        filter("192.168.1.10", "8.8.8.8");

        assertThat(forwarded).isFalse();
    }

    private MockServerWebExchange filter(String ip, String xForwardedFor) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("https://example.com/")
                .remoteAddress(new InetSocketAddress(ip, 12345));
        if (xForwardedFor != null) {
            request.header("X-Forwarded-For", xForwardedFor);
        }
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        new LocalClientRule().localClientFilter()
                .filter(exchange, _ -> Mono.fromRunnable(() -> forwarded.set(true)))
                .block();
        return exchange;
    }
}
