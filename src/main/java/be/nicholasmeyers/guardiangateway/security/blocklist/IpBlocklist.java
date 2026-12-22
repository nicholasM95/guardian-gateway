package be.nicholasmeyers.guardiangateway.security.blocklist;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

/**
 * Immutable set of IP addresses and networks (CIDR), IPv4 and IPv6. Networks are stored as sorted,
 * non-overlapping ranges, so a lookup is a binary search in memory.
 */
public final class IpBlocklist {

    public static final IpBlocklist EMPTY = new IpBlocklist(List.of(), List.of());

    private final Range[] ipv4;
    private final Range[] ipv6;

    private IpBlocklist(List<Range> ipv4, List<Range> ipv6) {
        this.ipv4 = merge(ipv4);
        this.ipv6 = merge(ipv6);
    }

    /**
     * @param entries IP addresses ({@code 1.2.3.4}) or networks ({@code 1.2.3.0/24})
     * @throws IllegalArgumentException when an entry is not a valid address or network
     */
    public static IpBlocklist of(Collection<String> entries) {
        List<Range> ipv4 = new ArrayList<>();
        List<Range> ipv6 = new ArrayList<>();
        for (String entry : entries) {
            Range range = Range.parse(entry);
            (range.start().length == 4 ? ipv4 : ipv6).add(range);
        }
        return new IpBlocklist(ipv4, ipv6);
    }

    public boolean contains(InetAddress address) {
        if (address == null) {
            return false;
        }
        Range[] ranges = address instanceof Inet4Address ? ipv4 : ipv6;
        byte[] ip = address.getAddress();

        int low = 0;
        int high = ranges.length - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            if (Arrays.compareUnsigned(ip, ranges[middle].start()) < 0) {
                high = middle - 1;
            } else if (Arrays.compareUnsigned(ip, ranges[middle].end()) > 0) {
                low = middle + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    private static Range[] merge(List<Range> ranges) {
        List<Range> merged = new ArrayList<>();
        for (Range range : ranges.stream().sorted(Comparator.comparing(Range::start, Arrays::compareUnsigned)).toList()) {
            Range last = merged.isEmpty() ? null : merged.getLast();
            if (last == null || Arrays.compareUnsigned(range.start(), last.end()) > 0) {
                merged.add(range);
            } else if (Arrays.compareUnsigned(range.end(), last.end()) > 0) {
                merged.set(merged.size() - 1, new Range(last.start(), range.end()));
            }
        }
        return merged.toArray(Range[]::new);
    }

    private record Range(byte[] start, byte[] end) {

        static Range parse(String entry) {
            int slash = entry.indexOf('/');
            // ofLiteral never does a DNS lookup, unlike getByName.
            byte[] start = InetAddress.ofLiteral(slash < 0 ? entry : entry.substring(0, slash)).getAddress();
            int bits = start.length * 8;
            int prefix = slash < 0 ? bits : Integer.parseInt(entry.substring(slash + 1));
            if (prefix < 0 || prefix > bits) {
                throw new IllegalArgumentException("Invalid network: " + entry);
            }

            byte[] end = start.clone();
            for (int bit = prefix; bit < bits; bit++) {
                int mask = 0x80 >>> (bit % 8);
                start[bit / 8] &= (byte) ~mask;
                end[bit / 8] |= (byte) mask;
            }
            return new Range(start, end);
        }
    }
}
