package be.nicholasmeyers.guardiangateway;

import be.nicholasmeyers.guardiangateway.event.ApplicationEventListener;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.nio.file.Path;

/**
 * Starts the full application context so a missing bean (for example after a dependency change) fails
 * the build instead of the deployed container.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("access_log")
class GuardianGatewayApplicationTest {

    @TempDir
    static Path certificatesDir;

    // Loads certificates and binds the HTTPS server on port 443 once the app is ready, which needs root.
    @MockitoBean
    ApplicationEventListener applicationEventListener;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("directory.certificates-path", certificatesDir::toString);
        registry.add("spring.kafka.bootstrap-servers", () -> "localhost:9092");
        registry.add("blocklist.spamhaus.enabled", () -> "false");
        registry.add("blocklist.abuseipdb.api-key", () -> "");
    }

    @Test
    void contextLoads() {
    }
}
