package be.nicholasmeyers.guardiangateway.security.blocklist;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import tools.jackson.databind.json.JsonMapper;

import java.net.InetAddress;
import java.util.List;
import java.util.stream.Stream;

/**
 * Keeps the Spamhaus DROP list (networks that are hijacked or run by criminals) in memory.
 * When a refresh fails, the previous list stays active.
 */
@Component
public class SpamhausBlocklist {

    private static final Logger log = LoggerFactory.getLogger(SpamhausBlocklist.class);

    private final BlocklistDownloader downloader;
    private final JsonMapper jsonMapper;
    private final boolean enabled;
    private final String url;
    private volatile IpBlocklist blocklist = IpBlocklist.EMPTY;

    public SpamhausBlocklist(BlocklistDownloader downloader,
                             JsonMapper jsonMapper,
                             @Value("${blocklist.spamhaus.enabled}") boolean enabled,
                             @Value("${blocklist.spamhaus.url}") String url) {
        this.downloader = downloader;
        this.jsonMapper = jsonMapper;
        this.enabled = enabled;
        this.url = url;
    }

    public boolean contains(InetAddress address) {
        return blocklist.contains(address);
    }

    // fixedRate, because Spring blocks the shared scheduler thread on a Mono with fixedDelay.
    @Scheduled(fixedRateString = "${blocklist.spamhaus.refresh-interval}")
    public Mono<Void> refresh() {
        if (!enabled) {
            return Mono.empty();
        }
        return Mono.zip(download("/drop_v4.json"), download("/drop_v6.json"))
                .doOnNext(lists -> {
                    List<String> networks = Stream.concat(lists.getT1().stream(), lists.getT2().stream()).toList();
                    blocklist = IpBlocklist.of(networks);
                    log.info("Loaded {} networks from Spamhaus DROP", networks.size());
                })
                .doOnError(e -> log.error("Failed to refresh Spamhaus DROP, keeping the previous list: {}", e.getMessage()))
                .onErrorComplete()
                .then();
    }

    private Mono<List<String>> download(String file) {
        return downloader.download(url + file, _ -> {
                })
                .map(this::parse)
                .filter(networks -> !networks.isEmpty())
                .switchIfEmpty(Mono.error(() -> new IllegalStateException(file + " contains no networks")));
    }

    // One JSON object per line; the last line holds metadata and has no cidr.
    private List<String> parse(String body) {
        return body.lines()
                .filter(line -> !line.isBlank())
                .map(line -> jsonMapper.readTree(line).path("cidr").asString(""))
                .filter(cidr -> !cidr.isEmpty())
                .toList();
    }
}
