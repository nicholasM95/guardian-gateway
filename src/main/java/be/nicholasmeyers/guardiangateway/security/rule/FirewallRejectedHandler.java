package be.nicholasmeyers.guardiangateway.security.rule;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.server.firewall.ServerExchangeRejectedException;
import org.springframework.security.web.server.firewall.ServerExchangeRejectedHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Records requests that the Spring Security firewall rejects (for example {@code //admin.php} or {@code TRACE})
 * as blocked. They never reach the gateway rules, so without this the access log has no status for them.
 */
@Component
public class FirewallRejectedHandler implements ServerExchangeRejectedHandler {

    private static final Logger log = LoggerFactory.getLogger(FirewallRejectedHandler.class);

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, ServerExchangeRejectedException exception) {
        return Mono.fromRunnable(() -> {
            log.info("request from {} is rejected by the firewall: {}",
                    exchange.getRequest().getRemoteAddress(), exception.getMessage());
            exchange.getResponse().setStatusCode(HttpStatus.BAD_REQUEST);
            exchange.getAttributes().put("status", "BLOCKED");
            exchange.getAttributes().put("blocked_by", "FIREWALL");
        });
    }
}
