package be.nicholasmeyers.guardiangateway.security.rule;

import be.nicholasmeyers.guardiangateway.security.blocklist.AbuseIpDbBlocklist;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;

import java.net.InetSocketAddress;

@Configuration
public class AbuseIpDbRule {

    private static final Logger log = LoggerFactory.getLogger(AbuseIpDbRule.class);
    private final AbuseIpDbBlocklist abuseIpDbBlocklist;

    public AbuseIpDbRule(AbuseIpDbBlocklist abuseIpDbBlocklist) {
        this.abuseIpDbBlocklist = abuseIpDbBlocklist;
    }

    public GatewayFilter abuseIpDbFilter() {
        return (exchange, chain) -> {
            // Uses the connection address: X-Forwarded-For is set by the client and can be spoofed.
            InetSocketAddress remoteAddress = exchange.getRequest().getRemoteAddress();

            if (remoteAddress != null && abuseIpDbBlocklist.contains(remoteAddress.getAddress())) {
                log.info("client {} is blocked by AbuseIPDB", remoteAddress);
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                exchange.getAttributes().put("status", "BLOCKED");
                exchange.getAttributes().put("blocked_by", "ABUSEIPDB");
                return exchange.getResponse().setComplete();
            }
            return chain.filter(exchange);
        };
    }
}
