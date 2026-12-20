package be.nicholasmeyers.guardiangateway.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Periodically rescans the certificates directory so renewed or newly issued certificates are served
 * for new TLS handshakes without restarting the gateway. Polling is used instead of a file watcher
 * because inotify events are not reliably delivered on Docker/Kubernetes volume mounts.
 */
@Component
public class CertificateReloadScheduler {

    private static final Logger log = LoggerFactory.getLogger(CertificateReloadScheduler.class);

    private final LoadExistingCertificatesService loadExistingCertificatesService;

    public CertificateReloadScheduler(LoadExistingCertificatesService loadExistingCertificatesService) {
        this.loadExistingCertificatesService = loadExistingCertificatesService;
    }

    @Scheduled(initialDelayString = "${directory.reload-interval:PT30S}", fixedDelayString = "${directory.reload-interval:PT30S}")
    public void reloadCertificates() {
        int reloaded = loadExistingCertificatesService.reloadCertificates();
        if (reloaded > 0) {
            log.info("Reloaded {} certificate(s) from disk", reloaded);
        }
    }
}
