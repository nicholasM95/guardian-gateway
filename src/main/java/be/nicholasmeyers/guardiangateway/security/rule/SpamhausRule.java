package be.nicholasmeyers.guardiangateway.security.rule;

import be.nicholasmeyers.guardiangateway.security.blocklist.SpamhausBlocklist;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;

import java.net.InetSocketAddress;

@Configuration
public class SpamhausRule {

    private static final Logger log = LoggerFactory.getLogger(SpamhausRule.class);
    private final SpamhausBlocklist spamhausBlocklist;

    public SpamhausRule(SpamhausBlocklist spamhausBlocklist) {
        this.spamhausBlocklist = spamhausBlocklist;
    }

    public GatewayFilter spamhausFilter() {
        return (exchange, chain) -> {
            // Uses the connection address: X-Forwarded-For is set by the client and can be spoofed.
            InetSocketAddress remoteAddress = exchange.getRequest().getRemoteAddress();

            if (remoteAddress != null && spamhausBlocklist.contains(remoteAddress.getAddress())) {
                log.info("client {} is blocked by Spamhaus DROP", remoteAddress);
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                exchange.getAttributes().put("status", "BLOCKED");
                exchange.getAttributes().put("blocked_by", "SPAMHAUS");
                return exchange.getResponse().setComplete();
            }
            return chain.filter(exchange);
        };
    }
}
