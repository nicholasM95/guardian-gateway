package be.nicholasmeyers.guardiangateway.security.rule;

import be.nicholasmeyers.guardiangateway.event.ApplicationEventListener;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Runs against the real filter chain, so it also proves that Spring Security uses the handler and that the
 * access log picks up the status.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("access_log")
class FirewallRejectedHandlerTest {

    @TempDir
    static Path certificatesDir;

    // Loads certificates and binds the HTTPS server on port 443 once the app is ready, which needs root.
    @MockitoBean
    ApplicationEventListener applicationEventListener;

    @MockitoBean
    KafkaTemplate<String, String> kafkaTemplate;

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("directory.certificates-path", certificatesDir::toString);
        registry.add("blocklist.spamhaus.enabled", () -> "false");
        registry.add("blocklist.abuseipdb.api-key", () -> "");
        registry.add("spring.kafka.bootstrap-servers", () -> "localhost:9092");
    }

    @ParameterizedTest
    @CsvSource({"GET,//admin.php", "GET,///admin.php", "GET,/a;b", "GET,/a%2Fb", "PROPFIND,/"})
    void logsRejectedRequestAsBlockedByFirewall(String method, String path) throws Exception {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("no broker in test")));

        HttpResponse<Void> response;
        try (HttpClient client = HttpClient.newHttpClient()) {
            response = client.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                    .method(method, HttpRequest.BodyPublishers.noBody())
                    .timeout(Duration.ofSeconds(5))
                    .build(), HttpResponse.BodyHandlers.discarding());
        }

        assertThat(response.statusCode()).isEqualTo(400);
        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate, timeout(5000)).send(anyString(), anyString(), payload.capture());
        assertThat(payload.getValue())
                .contains("\"request_status\":\"BLOCKED\"")
                .contains("\"blocked_by\":\"FIREWALL\"")
                .contains("\"status_code\":\"400\"");
    }
}
