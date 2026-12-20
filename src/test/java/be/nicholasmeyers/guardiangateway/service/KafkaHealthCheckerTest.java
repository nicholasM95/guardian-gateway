package be.nicholasmeyers.guardiangateway.service;

import org.junit.jupiter.api.Test;
import org.springframework.kafka.core.KafkaAdmin;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class KafkaHealthCheckerTest {

    @Test
    void reportsUnreachableWithinTimeoutWhenNoBrokerIsListening() throws IOException {
        KafkaHealthChecker checker = new KafkaHealthChecker(
                new KafkaAdmin(Map.of("bootstrap.servers", "127.0.0.1:" + freePort())),
                Duration.ofSeconds(1));

        try {
            long start = System.nanoTime();
            boolean reachable = checker.isKafkaReachable();
            Duration elapsed = Duration.ofNanos(System.nanoTime() - start);

            assertThat(reachable).isFalse();
            assertThat(elapsed).isLessThan(Duration.ofSeconds(5));
        } finally {
            checker.destroy();
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
