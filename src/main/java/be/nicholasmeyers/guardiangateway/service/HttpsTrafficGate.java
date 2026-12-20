package be.nicholasmeyers.guardiangateway.service;

import be.nicholasmeyers.guardiangateway.config.MultiPortConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.function.BooleanSupplier;

/**
 * Decides whether the HTTPS server on port 443 accepts traffic.
 * <p>
 * Port 443 only opens once the certificates are loaded and Kafka (where every request is access-logged)
 * is reachable. When Kafka stays unreachable for {@code failureThreshold} consecutive checks, port 443 is
 * closed so no unlogged traffic is let through; it reopens as soon as Kafka is reachable again. Without the
 * {@code access_log} profile there is no Kafka dependency and port 443 opens as soon as the certificates are loaded.
 * The application keeps running meanwhile: restarting would not bring Kafka back.
 */
@Component
public class HttpsTrafficGate {

    private static final Logger log = LoggerFactory.getLogger(HttpsTrafficGate.class);

    private final MultiPortConfig multiPortConfig;
    private final BooleanSupplier kafkaReachable;
    private final int failureThreshold;

    private boolean certificatesLoaded;
    private int consecutiveFailures;

    @Autowired
    public HttpsTrafficGate(MultiPortConfig multiPortConfig,
                            ObjectProvider<KafkaHealthChecker> kafkaHealthChecker,
                            @Value("${access-log.kafka-health.failure-threshold:3}") int failureThreshold) {
        this(multiPortConfig, toSupplier(kafkaHealthChecker.getIfAvailable()), failureThreshold);
    }

    HttpsTrafficGate(MultiPortConfig multiPortConfig, BooleanSupplier kafkaReachable, int failureThreshold) {
        this.multiPortConfig = multiPortConfig;
        this.kafkaReachable = kafkaReachable;
        this.failureThreshold = Math.max(1, failureThreshold);
    }

    public synchronized void certificatesLoaded() {
        certificatesLoaded = true;
        evaluate();
    }

    @Scheduled(initialDelayString = "${access-log.kafka-health.interval:PT10S}",
            fixedDelayString = "${access-log.kafka-health.interval:PT10S}")
    public synchronized void evaluate() {
        if (!certificatesLoaded) {
            return;
        }

        if (kafkaReachable.getAsBoolean()) {
            if (!multiPortConfig.isHttpsServerRunning()) {
                log.info("Kafka is reachable, opening port 443");
                multiPortConfig.startHttpsServer();
            }
            consecutiveFailures = 0;
            return;
        }

        consecutiveFailures++;
        if (!multiPortConfig.isHttpsServerRunning()) {
            log.warn("Kafka is not reachable, port 443 stays closed");
        } else if (consecutiveFailures >= failureThreshold) {
            log.error("Kafka not reachable for {} consecutive checks, closing port 443 until it is back", consecutiveFailures);
            multiPortConfig.stopHttpsServer();
        } else {
            log.warn("Kafka not reachable ({}/{} checks before closing port 443)", consecutiveFailures, failureThreshold);
        }
    }

    private static BooleanSupplier toSupplier(KafkaHealthChecker kafkaHealthChecker) {
        return kafkaHealthChecker != null ? kafkaHealthChecker::isKafkaReachable : () -> true;
    }
}
