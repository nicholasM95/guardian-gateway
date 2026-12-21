package be.nicholasmeyers.guardiangateway.security.rule;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.util.StringUtils;

@Configuration
public class UserAgentRequiredRule {

    private static final Logger log = LoggerFactory.getLogger(UserAgentRequiredRule.class);

    public GatewayFilter userAgentRequiredFilter() {
        return (exchange, chain) -> {
            String userAgent = exchange.getRequest().getHeaders().getFirst(HttpHeaders.USER_AGENT);

            if (!StringUtils.hasText(userAgent)) {
                log.info("request from {} without user agent is blocked", exchange.getRequest().getRemoteAddress());
                exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
                exchange.getAttributes().put("status", "BLOCKED");
                exchange.getAttributes().put("blocked_by", "USER_AGENT_REQUIRED");
                return exchange.getResponse().setComplete();
            }
            return chain.filter(exchange);
        };
    }
}
