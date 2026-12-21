package be.nicholasmeyers.guardiangateway.filter;

import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AccessLogFilterTest {

    private static final String TOPIC = "access_logs";
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final JsonMapper jsonMapper = JsonMapper.builder().build();
    private final WebFilterChain chain = exchange -> {
        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
        return Mono.empty();
    };

    private KafkaTemplate<String, String> kafkaTemplate;
    private AccessLogFilter filter;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        kafkaTemplate = mock(KafkaTemplate.class);
        filter = new AccessLogFilter(kafkaTemplate, jsonMapper, TOPIC);
    }

    @Test
    void publishesOneJsonMessageWithUniqueKey() {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenAnswer(invocation -> CompletableFuture.completedFuture(sendResult(
                        invocation.getArgument(0), invocation.getArgument(1), invocation.getArgument(2))));
        MockServerWebExchange exchange = exchange();

        filter.filter(exchange, chain).block(TIMEOUT);

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate, times(1)).send(eq(TOPIC), key.capture(), payload.capture());
        assertThatCode(() -> UUID.fromString(key.getValue())).doesNotThrowAnyException();

        Map<String, Object> logEntry = jsonMapper.readValue(payload.getValue(), new TypeReference<>() {});
        assertThat(logEntry.keySet()).containsExactlyInAnyOrder(
                "timestamp", "method", "path", "schema", "port", "client_ip", "status_code",
                "duration_ms", "user_agent", "host", "request_status", "blocked_by");
        assertThat(logEntry.values()).allSatisfy(value -> assertThat(value).isInstanceOf(String.class));
        assertThat(logEntry.get("method")).isEqualTo("GET");
        assertThat(logEntry.get("path")).isEqualTo("/some/path");
        assertThat(logEntry.get("schema")).isEqualTo("https");
        assertThat(logEntry.get("port")).isEqualTo("443");
        assertThat(logEntry.get("client_ip")).isEqualTo("10.0.0.1");
        assertThat(logEntry.get("status_code")).isEqualTo("403");
        assertThat(logEntry.get("user_agent")).isEqualTo("test-agent");
        assertThat(logEntry.get("host")).isEqualTo("example.com");
        assertThat(logEntry.get("request_status")).isEqualTo("BLOCKED");
        assertThat(logEntry.get("blocked_by")).isEqualTo("IP_HOST");
    }

    @Test
    void omitsBlockedByWhenRequestIsAllowed() {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenAnswer(invocation -> CompletableFuture.completedFuture(sendResult(
                        invocation.getArgument(0), invocation.getArgument(1), invocation.getArgument(2))));
        MockServerWebExchange exchange = exchange();
        exchange.getAttributes().put("status", "ALLOWED");
        exchange.getAttributes().remove("blocked_by");

        filter.filter(exchange, chain).block(TIMEOUT);

        ArgumentCaptor<String> payload = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate).send(eq(TOPIC), anyString(), payload.capture());
        Map<String, Object> logEntry = jsonMapper.readValue(payload.getValue(), new TypeReference<>() {});
        assertThat(logEntry.get("request_status")).isEqualTo("ALLOWED");
        assertThat(logEntry).doesNotContainKey("blocked_by");
    }

    @Test
    void completesRequestWhenKafkaSendFails() {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("broker down")));

        assertThatCode(() -> filter.filter(exchange(), chain).block(TIMEOUT)).doesNotThrowAnyException();
        verify(kafkaTemplate, times(1)).send(eq(TOPIC), anyString(), anyString());
    }

    @Test
    void usesADifferentKeyForEveryRequest() {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenAnswer(invocation -> CompletableFuture.completedFuture(sendResult(
                        invocation.getArgument(0), invocation.getArgument(1), invocation.getArgument(2))));

        filter.filter(exchange(), chain).block(TIMEOUT);
        filter.filter(exchange(), chain).block(TIMEOUT);

        ArgumentCaptor<String> keys = ArgumentCaptor.forClass(String.class);
        verify(kafkaTemplate, times(2)).send(eq(TOPIC), keys.capture(), anyString());
        assertThat(keys.getAllValues()).doesNotHaveDuplicates();
    }

    @Test
    void completesRequestWhenKafkaSendThrows() {
        when(kafkaTemplate.send(anyString(), anyString(), anyString()))
                .thenThrow(new IllegalStateException("metadata not available"));

        assertThatCode(() -> filter.filter(exchange(), chain).block(TIMEOUT)).doesNotThrowAnyException();
    }

    private MockServerWebExchange exchange() {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest
                .get("https://example.com/some/path")
                .header("Host", "example.com")
                .header("User-Agent", "test-agent")
                .header("X-Forwarded-For", "10.0.0.1, 10.0.0.2"));
        exchange.getAttributes().put("status", "BLOCKED");
        exchange.getAttributes().put("blocked_by", "IP_HOST");
        return exchange;
    }

    private SendResult<String, String> sendResult(String topic, String key, String value) {
        return new SendResult<>(new ProducerRecord<>(topic, key, value),
                new RecordMetadata(new TopicPartition(topic, 0), 42L, 0, 0L, 0, 0));
    }
}
