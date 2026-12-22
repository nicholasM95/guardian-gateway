package be.nicholasmeyers.guardiangateway.controller;

import be.nicholasmeyers.guardiangateway.config.ApplicationProperties;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CertControllerTest {

    @Test
    void marksChallengeRequestAsAllowed() {
        WebClient.Builder webClientBuilder = WebClient.builder().exchangeFunction(
                _ -> Mono.just(ClientResponse.create(HttpStatus.OK).body("challenge").build()));
        CertController controller = new CertController(new ApplicationProperties(), webClientBuilder);
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("http://example.com/.well-known/acme-challenge/token"));

        String challenge = controller.getChallenge(Map.of("host", "example.com"), "token", exchange)
                .block(Duration.ofSeconds(5));

        assertThat(challenge).isEqualTo("challenge");
        assertThat(exchange.getAttributes()).containsEntry("status", "ALLOWED")
                .doesNotContainKey("blocked_by");
    }
}
