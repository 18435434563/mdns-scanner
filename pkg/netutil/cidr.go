package netutil

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ExpandCIDR returns all host IPs in a CIDR range.
func ExpandCIDR(cidr string) ([]net.IP, error) {
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Try as single IP
		singleIP := net.ParseIP(cidr)
		if singleIP != nil {
			return []net.IP{singleIP}, nil
		}
		return nil, fmt.Errorf("invalid CIDR or IP: %s", cidr)
	}

	var ips []net.IP
	for ip := ip.Mask(ipNet.Mask); ipNet.Contains(ip); incIP(ip) {
		tmp := make(net.IP, len(ip))
		copy(tmp, ip)
		ips = append(ips, tmp)
	}

	// Remove network and broadcast addresses for /31 and larger
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}

	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// ParsePortRange parses a port range string like "1-1024" or "80" or "80,443,8080"
// Returns a map of ports for fast lookup.
func ParsePortRange(portRange string) (map[int]bool, error) {
	ports := make(map[int]bool)

	if portRange == "" || portRange == "all" {
		for i := 1; i <= 65535; i++ {
			ports[i] = true
		}
		return ports, nil
	}

	parts := strings.Split(portRange, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range start: %s", bounds[0])
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range end: %s", bounds[1])
			}
			if start > end || start < 1 || end > 65535 {
				return nil, fmt.Errorf("invalid port range: %d-%d", start, end)
			}
			for i := start; i <= end; i++ {
				ports[i] = true
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port: %s", part)
			}
			if p < 1 || p > 65535 {
				return nil, fmt.Errorf("port out of range: %d", p)
			}
			ports[p] = true
		}
	}

	return ports, nil
}

// ContainsIP checks if the given IP is within the CIDR range.
func ContainsIP(cidr string, ip net.IP) bool {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Single IP comparison
		singleIP := net.ParseIP(cidr)
		if singleIP != nil {
			return singleIP.Equal(ip)
		}
		return false
	}
	return ipNet.Contains(ip)
}
