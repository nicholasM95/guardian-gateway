package be.nicholasmeyers.guardiangateway;

import be.nicholasmeyers.guardiangateway.config.DirectoryPropertiesConfig;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.ReactiveUserDetailsServiceAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.reactive.ReactiveWebSecurityAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(exclude = {ReactiveWebSecurityAutoConfiguration.class, ReactiveUserDetailsServiceAutoConfiguration.class})
@EnableConfigurationProperties(DirectoryPropertiesConfig.class)
@EnableScheduling
public class GuardianGatewayApplication {
    public static void main(String[] args) {
        SpringApplication.run(GuardianGatewayApplication.class, args);
    }
}
