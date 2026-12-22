package be.nicholasmeyers.guardiangateway.security.blocklist;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class IpBlocklistTest {

    // Unsorted, with 200.1.2.0/24 and 200.1.2.3 nested in 200.1.0.0/16.
    private final IpBlocklist blocklist = IpBlocklist.of(List.of("200.1.2.0/24", "1.10.16.0/20", "200.1.0.0/16",
            "200.1.2.3", "45.1.1.1", "2001:678:738::/48", "2001:db8::7"));

    @ParameterizedTest
    @ValueSource(strings = {"1.10.16.0", "1.10.31.255", "200.1.0.0", "200.1.2.3", "200.1.255.255", "45.1.1.1",
            "::ffff:45.1.1.1", "2001:678:738::", "2001:678:738:ffff:ffff:ffff:ffff:ffff", "2001:db8::7"})
    void containsListedAddresses(String ip) {
        assertThat(blocklist.contains(InetAddress.ofLiteral(ip))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.10.15.255", "1.10.32.0", "200.0.255.255", "200.2.0.0", "45.1.1.0", "45.1.1.2",
            "0.0.0.0", "255.255.255.255", "2001:678:737:ffff::", "2001:678:739::", "2001:db8::8"})
    void doesNotContainOtherAddresses(String ip) {
        assertThat(blocklist.contains(InetAddress.ofLiteral(ip))).isFalse();
    }

    @Test
    void emptyListContainsNothing() {
        assertThat(IpBlocklist.EMPTY.contains(InetAddress.ofLiteral("1.2.3.4"))).isFalse();
        assertThat(IpBlocklist.EMPTY.contains(null)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"example.com", "1.2.3.4/33", "<html>"})
    void rejectsInvalidEntries(String entry) {
        assertThatThrownBy(() -> IpBlocklist.of(List.of(entry))).isInstanceOf(IllegalArgumentException.class);
    }
}
