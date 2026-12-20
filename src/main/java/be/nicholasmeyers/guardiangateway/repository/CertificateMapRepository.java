package be.nicholasmeyers.guardiangateway.repository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class CertificateMapRepository implements CertificateRepository {

    private static final Logger log = LoggerFactory.getLogger(CertificateMapRepository.class);
    private final Map<String, CertificateEntity> certificateMap = new ConcurrentHashMap<>();

    @Override
    public void save(CertificateEntity certificateEntity) {
        if (certificateMap.put(certificateEntity.getDomain(), certificateEntity) != null) {
            log.info("Replaced existing certificate for domain: {}", certificateEntity.getDomain());
        }
    }

    @Override
    public List<CertificateEntity> findAll() {
        return certificateMap.values().stream().toList();
    }
}
