package be.nicholasmeyers.guardiangateway.security.rule;

import be.nicholasmeyers.guardiangateway.security.blocklist.AbuseIpDbBlocklist;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AbuseIpDbRuleTest {

    private final AtomicBoolean forwarded = new AtomicBoolean();

    @Test
    void blocksListedClients() {
        MockServerWebExchange exchange = filter("1.2.3.4", "8.8.8.8");

        assertThat(forwarded).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(exchange.getAttributes()).containsEntry("status", "BLOCKED")
                .containsEntry("blocked_by", "ABUSEIPDB");
    }

    @Test
    void allowsOtherClientsAndIgnoresXForwardedFor() {
        MockServerWebExchange exchange = filter("8.8.8.8", "1.2.3.4");

        assertThat(forwarded).isTrue();
        assertThat(exchange.getAttributes()).doesNotContainKey("blocked_by");
    }

    private MockServerWebExchange filter(String ip, String xForwardedFor) {
        AbuseIpDbBlocklist blocklist = mock(AbuseIpDbBlocklist.class);
        when(blocklist.contains(InetAddress.ofLiteral("1.2.3.4"))).thenReturn(true);
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("https://example.com/")
                .remoteAddress(new InetSocketAddress(ip, 12345))
                .header("X-Forwarded-For", xForwardedFor));
        new AbuseIpDbRule(blocklist).abuseIpDbFilter()
                .filter(exchange, _ -> Mono.fromRunnable(() -> forwarded.set(true)))
                .block();
        return exchange;
    }
}
