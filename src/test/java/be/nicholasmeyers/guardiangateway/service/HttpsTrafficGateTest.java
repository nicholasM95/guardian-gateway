package be.nicholasmeyers.guardiangateway.service;

import be.nicholasmeyers.guardiangateway.config.MultiPortConfig;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class HttpsTrafficGateTest {

    private final FakeHttpsServer server = new FakeHttpsServer();
    private final AtomicBoolean kafkaReachable = new AtomicBoolean(true);
    private final HttpsTrafficGate gate = new HttpsTrafficGate(server, kafkaReachable::get, 3);

    @Test
    void keepsPortClosedUntilCertificatesAreLoaded() {
        gate.evaluate();

        assertThat(server.running).isFalse();
        assertThat(server.starts).isZero();
    }

    @Test
    void opensPortWhenCertificatesAreLoadedAndKafkaIsReachable() {
        gate.certificatesLoaded();

        assertThat(server.running).isTrue();
    }

    @Test
    void keepsPortClosedAtStartupWhileKafkaIsUnreachable() {
        kafkaReachable.set(false);

        gate.certificatesLoaded();
        gate.evaluate();
        gate.evaluate();
        gate.evaluate();

        assertThat(server.running).isFalse();
        assertThat(server.starts).isZero();
    }

    @Test
    void closesPortOnlyAfterConsecutiveFailuresReachTheThreshold() {
        gate.certificatesLoaded();
        kafkaReachable.set(false);

        gate.evaluate();
        gate.evaluate();
        assertThat(server.running).isTrue();

        gate.evaluate();
        assertThat(server.running).isFalse();
        assertThat(server.stops).isEqualTo(1);
    }

    @Test
    void resetsFailureCountWhenKafkaRecoversBeforeTheThreshold() {
        gate.certificatesLoaded();

        kafkaReachable.set(false);
        gate.evaluate();
        gate.evaluate();
        kafkaReachable.set(true);
        gate.evaluate();
        kafkaReachable.set(false);
        gate.evaluate();
        gate.evaluate();

        assertThat(server.running).isTrue();
        assertThat(server.stops).isZero();
    }

    @Test
    void reopensPortWhenKafkaIsReachableAgain() {
        gate.certificatesLoaded();
        kafkaReachable.set(false);
        gate.evaluate();
        gate.evaluate();
        gate.evaluate();
        assertThat(server.running).isFalse();

        kafkaReachable.set(true);
        gate.evaluate();

        assertThat(server.running).isTrue();
        assertThat(server.starts).isEqualTo(2);
    }

    private static final class FakeHttpsServer extends MultiPortConfig {
        private boolean running;
        private int starts;
        private int stops;

        FakeHttpsServer() {
            super(null, null);
        }

        @Override
        public synchronized void startHttpsServer() {
            if (running) return;
            running = true;
            starts++;
        }

        @Override
        public synchronized void stopHttpsServer() {
            if (!running) return;
            running = false;
            stops++;
        }

        @Override
        public synchronized boolean isHttpsServerRunning() {
            return running;
        }
    }
}
