package be.nicholasmeyers.guardiangateway.event;

import be.nicholasmeyers.guardiangateway.service.HttpsTrafficGate;
import be.nicholasmeyers.guardiangateway.service.LoadExistingCertificatesService;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
public class ApplicationEventListener {

    private final LoadExistingCertificatesService loadExistingCertificatesService;
    private final HttpsTrafficGate httpsTrafficGate;

    public ApplicationEventListener(LoadExistingCertificatesService loadExistingCertificatesService, HttpsTrafficGate httpsTrafficGate) {
        this.loadExistingCertificatesService = loadExistingCertificatesService;
        this.httpsTrafficGate = httpsTrafficGate;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void handleApplicationReadyEvent() {
        loadExistingCertificatesService.loadExistingCertificates();
    }

    @EventListener(LoadExistingCertificatesDoneEvent.class)
    public void handleLoadExistingCertificatesDoneEvent() {
        httpsTrafficGate.certificatesLoaded();
    }
}
