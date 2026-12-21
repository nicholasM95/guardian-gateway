package be.nicholasmeyers.guardiangateway.security.rule;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class UserAgentRequiredRuleTest {

    private final AtomicBoolean forwarded = new AtomicBoolean();

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "   "})
    void blocksRequestsWithoutUserAgent(String userAgent) {
        MockServerWebExchange exchange = filter(userAgent);

        assertThat(forwarded).isFalse();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(exchange.getAttributes()).containsEntry("status", "BLOCKED")
                .containsEntry("blocked_by", "USER_AGENT_REQUIRED");
    }

    @Test
    void allowsRequestsWithUserAgent() {
        MockServerWebExchange exchange = filter("Mozilla/5.0");

        assertThat(forwarded).isTrue();
        assertThat(exchange.getAttributes()).doesNotContainKey("blocked_by");
    }

    private MockServerWebExchange filter(String userAgent) {
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("https://example.com/");
        if (userAgent != null) {
            request.header("User-Agent", userAgent);
        }
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        new UserAgentRequiredRule().userAgentRequiredFilter()
                .filter(exchange, _ -> Mono.fromRunnable(() -> forwarded.set(true)))
                .block();
        return exchange;
    }
}
