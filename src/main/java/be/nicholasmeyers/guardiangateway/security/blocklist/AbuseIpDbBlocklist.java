package be.nicholasmeyers.guardiangateway.security.blocklist;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import reactor.core.publisher.Mono;

import java.net.InetAddress;
import java.util.List;

/**
 * Keeps the AbuseIPDB blacklist (addresses that are reported most for attacks) in memory. Inactive without
 * an API key. When a refresh fails, the previous list stays active.
 */
@Component
public class AbuseIpDbBlocklist {

    private static final Logger log = LoggerFactory.getLogger(AbuseIpDbBlocklist.class);

    private final BlocklistDownloader downloader;
    private final String url;
    private final String apiKey;
    private volatile IpBlocklist blocklist = IpBlocklist.EMPTY;

    public AbuseIpDbBlocklist(BlocklistDownloader downloader,
                              @Value("${blocklist.abuseipdb.url}") String url,
                              @Value("${blocklist.abuseipdb.api-key}") String apiKey) {
        this.downloader = downloader;
        this.url = url;
        this.apiKey = apiKey;
    }

    public boolean contains(InetAddress address) {
        return blocklist.contains(address);
    }

    // fixedRate, because Spring blocks the shared scheduler thread on a Mono with fixedDelay.
    @Scheduled(fixedRateString = "${blocklist.abuseipdb.refresh-interval}")
    public Mono<Void> refresh() {
        if (!StringUtils.hasText(apiKey)) {
            log.warn("No AbuseIPDB API key configured, the AbuseIPDB rule blocks nothing");
            return Mono.empty();
        }
        return downloader.download(url, headers -> {
                    headers.set("Key", apiKey);
                    headers.setAccept(List.of(MediaType.TEXT_PLAIN));
                })
                .map(body -> body.lines().map(String::trim).filter(line -> !line.isEmpty()).toList())
                .filter(addresses -> !addresses.isEmpty())
                .switchIfEmpty(Mono.error(() -> new IllegalStateException("the blacklist is empty")))
                .doOnNext(addresses -> {
                    blocklist = IpBlocklist.of(addresses);
                    log.info("Loaded {} addresses from AbuseIPDB", addresses.size());
                })
                .doOnError(e -> log.error("Failed to refresh AbuseIPDB, keeping the previous list: {}", e.getMessage()))
                .onErrorComplete()
                .then();
    }
}
