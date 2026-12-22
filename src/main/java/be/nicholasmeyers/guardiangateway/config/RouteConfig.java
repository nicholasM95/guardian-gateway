package be.nicholasmeyers.guardiangateway.config;

import be.nicholasmeyers.guardiangateway.security.rule.AbuseIpDbRule;
import be.nicholasmeyers.guardiangateway.security.rule.HostRequiredRule;
import be.nicholasmeyers.guardiangateway.security.rule.LocalClientRule;
import be.nicholasmeyers.guardiangateway.security.rule.SpamhausRule;
import be.nicholasmeyers.guardiangateway.security.rule.UserAgentRequiredRule;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static be.nicholasmeyers.guardiangateway.config.RouteType.PROXY;

@Configuration
public class RouteConfig {

    private final HostRequiredRule hostRequiredRule;
    private final LocalClientRule localClientRule;
    private final SpamhausRule spamhausRule;
    private final AbuseIpDbRule abuseIpDbRule;
    private final UserAgentRequiredRule userAgentRequiredRule;

    public RouteConfig(HostRequiredRule hostRequiredRule,
                       LocalClientRule localClientRule,
                       SpamhausRule spamhausRule,
                       AbuseIpDbRule abuseIpDbRule,
                       UserAgentRequiredRule userAgentRequiredRule) {
        this.hostRequiredRule = hostRequiredRule;
        this.localClientRule = localClientRule;
        this.spamhausRule = spamhausRule;
        this.abuseIpDbRule = abuseIpDbRule;
        this.userAgentRequiredRule = userAgentRequiredRule;
    }

    @Bean
    public RouteLocator routes(RouteLocatorBuilder builder, ApplicationProperties applicationProperties) {
        RouteLocatorBuilder.Builder routes = builder.routes();

        applicationProperties.getConfig().forEach(config -> {
            if (PROXY.equals(config.getType())) {
                routes.route(config.getName(), r -> r
                        .host(config.getHost())
                        .filters(f -> f
                                .preserveHostHeader()
                                .addRequestHeader("X-Forwarded-Host", config.getHost())
                                .filter(hostRequiredRule.hostRequiredFilter())
                                .filter(localClientRule.localClientFilter())
                                .filter(spamhausRule.spamhausFilter())
                                .filter(abuseIpDbRule.abuseIpDbFilter())
                                .filter(userAgentRequiredRule.userAgentRequiredFilter())
                        )
                        .uri(config.getService()));
            } else {
                routes.route(config.getName(), r -> r
                        .host(config.getHost())
                        .filters(f -> f
                                .filter(hostRequiredRule.hostRequiredFilter())
                                .filter(localClientRule.localClientFilter())
                                .filter(spamhausRule.spamhausFilter())
                                .filter(abuseIpDbRule.abuseIpDbFilter())
                                .filter(userAgentRequiredRule.userAgentRequiredFilter())
                                .redirect(301, config.getService()))
                        .uri("no://op"));
            }
        });

        return routes.build();
    }
}
