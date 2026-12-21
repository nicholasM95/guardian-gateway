package be.nicholasmeyers.guardiangateway.filter;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

@Order(-101)
@Profile("access_log")
@Component
public class AccessLogFilter implements WebFilter {

    private static final Logger log = LoggerFactory.getLogger(AccessLogFilter.class);
    private final KafkaTemplate<String, String> kafkaTemplate;
    private final JsonMapper jsonMapper;
    private final String topic;

    public AccessLogFilter(KafkaTemplate<String, String> kafkaTemplate,
                           JsonMapper jsonMapper,
                           @Value("${access-log.topic}") String topic) {
        this.kafkaTemplate = kafkaTemplate;
        this.jsonMapper = jsonMapper;
        this.topic = topic;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        long startTime = System.currentTimeMillis();

        return chain.filter(exchange)
                .doFinally(signalType -> {
                    log.debug("Request processing finished for path: {}", exchange.getRequest().getURI().getPath());
                })
                .then(Mono.defer(() -> {
                    long duration = System.currentTimeMillis() - startTime;

                    Map<String, String> logEntry = new HashMap<>();
                    logEntry.put("timestamp", Instant.now().toString());
                    logEntry.put("method", exchange.getRequest().getMethod().name());
                    logEntry.put("path", exchange.getRequest().getURI().getPath());
                    logEntry.put("schema", exchange.getRequest().getURI().getScheme() != null
                            ? exchange.getRequest().getURI().getScheme() : "unknown");
                    logEntry.put("port", String.valueOf(exchange.getRequest().getURI().getPort() != -1
                            ? exchange.getRequest().getURI().getPort() : getDefaultPort(exchange.getRequest().getURI().getScheme())));
                    logEntry.put("client_ip", getClientIp(exchange));
                    logEntry.put("status_code", String.valueOf(exchange.getResponse().getStatusCode() != null
                            ? exchange.getResponse().getStatusCode().value() : 0));
                    logEntry.put("duration_ms", String.valueOf(duration));

                    logEntry.put("user_agent", exchange.getRequest().getHeaders().getFirst("User-Agent") != null
                            ? exchange.getRequest().getHeaders().getFirst("User-Agent") : "N/A");
                    String host = exchange.getRequest().getHeaders().getFirst("Host") != null
                            ? exchange.getRequest().getHeaders().getFirst("Host") : "N/A";
                    logEntry.put("host", host);
                    String requestStatus = (String) exchange.getAttributes().get("status");

                    if (requestStatus == null || requestStatus.isEmpty()) {
                        log.error("Missing request status");
                        requestStatus = "MISSING";
                    }
                    logEntry.put("request_status", requestStatus);

                    String blockedBy = (String) exchange.getAttributes().get("blocked_by");
                    if (blockedBy != null) {
                        logEntry.put("blocked_by", blockedBy);
                    }

                    return Mono.fromCallable(() -> jsonMapper.writeValueAsString(logEntry))
                            .flatMap(json -> Mono.fromFuture(kafkaTemplate.send(topic, UUID.randomUUID().toString(), json)))
                            .doOnSuccess(result -> log.info("Successfully published access log to topic '{}' (key: {}, partition: {}, offset: {})",
                                    topic, result.getProducerRecord().key(), result.getRecordMetadata().partition(), result.getRecordMetadata().offset()))
                            .doOnError(e -> log.error("Failed to publish access log to Kafka topic '{}': {}", topic, e.getMessage(), e))
                            .onErrorComplete()
                            .then()
                            .subscribeOn(Schedulers.boundedElastic());
                }));
    }

    private String getClientIp(ServerWebExchange exchange) {
        if (log.isDebugEnabled()) {
            log.debug("Client IP sources for {} {}: remoteAddress={}, localAddress={}, X-Forwarded-For={}, Forwarded={}, X-Real-IP={}",
                    exchange.getRequest().getMethod(),
                    exchange.getRequest().getURI(),
                    exchange.getRequest().getRemoteAddress(),
                    exchange.getRequest().getLocalAddress(),
                    exchange.getRequest().getHeaders().get("X-Forwarded-For"),
                    exchange.getRequest().getHeaders().get("Forwarded"),
                    exchange.getRequest().getHeaders().get("X-Real-IP"));
        }
        String xForwardedFor = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            log.debug("X-Forwarded-For header found: {}", xForwardedFor);
            return xForwardedFor.split(",")[0].trim();
        }
        return exchange.getRequest().getRemoteAddress() != null
                ? exchange.getRequest().getRemoteAddress().getAddress().getHostAddress()
                : "unknown";
    }

    private int getDefaultPort(String scheme) {
        if ("https".equalsIgnoreCase(scheme)) {
            return 443;
        } else if ("http".equalsIgnoreCase(scheme)) {
            return 80;
        }
        return 0;
    }
}
