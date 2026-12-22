package be.nicholasmeyers.guardiangateway.security.blocklist;

import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientRequestException;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;

import java.time.Duration;
import java.util.function.Consumer;

@Component
public class BlocklistDownloader {

    private static final int MAX_SIZE = 5 * 1024 * 1024;
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final WebClient webClient;

    public BlocklistDownloader(WebClient.Builder webClientBuilder) {
        this.webClient = webClientBuilder.clone()
                .codecs(codecs -> codecs.defaultCodecs().maxInMemorySize(MAX_SIZE))
                .build();
    }

    public Mono<String> download(String url, Consumer<HttpHeaders> headers) {
        return webClient.get()
                .uri(url)
                .headers(headers)
                .retrieve()
                .bodyToMono(String.class)
                .timeout(TIMEOUT)
                // Client errors such as an invalid key or an exceeded daily limit do not go away by retrying.
                .retryWhen(Retry.backoff(3, Duration.ofSeconds(10)).filter(BlocklistDownloader::isTemporary));
    }

    private static boolean isTemporary(Throwable e) {
        return e instanceof WebClientRequestException
                || e instanceof WebClientResponseException response && response.getStatusCode().is5xxServerError();
    }
}
