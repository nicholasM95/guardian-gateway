package be.nicholasmeyers.guardiangateway.security.rule;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;

@Configuration
public class LocalClientRule {

    private static final Logger log = LoggerFactory.getLogger(LocalClientRule.class);

    public GatewayFilter localClientFilter() {
        return (exchange, chain) -> {
            // Uses the connection address: X-Forwarded-For is set by the client and can be spoofed.
            InetSocketAddress remoteAddress = exchange.getRequest().getRemoteAddress();

            if (remoteAddress != null && isLocal(remoteAddress.getAddress())) {
                log.info("local client {} is blocked", remoteAddress);
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                exchange.getAttributes().put("status", "BLOCKED");
                exchange.getAttributes().put("blocked_by", "LOCAL_CLIENT");
                return exchange.getResponse().setComplete();
            }
            return chain.filter(exchange);
        };
    }

    private boolean isLocal(InetAddress address) {
        return address != null
                && (address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || isUniqueLocalIpv6(address));
    }

    // fc00::/7, the IPv6 counterpart of the private IPv4 ranges, is not covered by isSiteLocalAddress().
    private boolean isUniqueLocalIpv6(InetAddress address) {
        return address instanceof Inet6Address && (address.getAddress()[0] & 0xfe) == 0xfc;
    }
}
