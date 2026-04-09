package scanner

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/tal/mdns-scanner/pkg/model"
	"github.com/tal/mdns-scanner/pkg/netutil"
)

const (
	mdnsAddr4    = "224.0.0.251:5353"
	mdnsPort     = 5353
	dnsSDService = "_services._dns-sd._udp.local."
)

// Config holds scanner configuration.
type Config struct {
	CIDR       string
	Ports      map[int]bool
	Timeout    time.Duration
	Interface  string
	Verbose    bool
}

// Scanner performs mDNS discovery on a network.
type Scanner struct {
	config  Config
	assets  map[string]*model.Asset // keyed by IP
	mu      sync.Mutex
}

// New creates a new Scanner.
func New(config Config) *Scanner {
	return &Scanner{
		config: config,
		assets: make(map[string]*model.Asset),
	}
}

// Scan performs mDNS discovery and returns discovered assets.
func (s *Scanner) Scan(ctx context.Context) ([]*model.Asset, error) {
	if s.config.Verbose {
		log.Println("[*] Starting mDNS scan...")
	}

	// Step 1: Discover all service types via DNS-SD
	serviceTypes, err := s.discoverServiceTypes(ctx)
	if err != nil {
		log.Printf("[!] DNS-SD service enumeration error: %v, falling back to common services", err)
		serviceTypes = getCommonServiceTypes()
	}

	if len(serviceTypes) == 0 {
		serviceTypes = getCommonServiceTypes()
	}

	if s.config.Verbose {
		log.Printf("[*] Discovered %d service types", len(serviceTypes))
		for _, st := range serviceTypes {
			log.Printf("    - %s", st)
		}
	}

	// Step 2: For each service type, browse for instances
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5) // concurrency limiter

	for _, svcType := range serviceTypes {
		wg.Add(1)
		sem <- struct{}{}
		go func(st string) {
			defer wg.Done()
			defer func() { <-sem }()
			s.browseService(ctx, st)
		}(svcType)
	}

	wg.Wait()

	// Step 3: Collect and filter results
	results := s.filterResults()

	if s.config.Verbose {
		log.Printf("[*] Scan complete. Found %d assets.", len(results))
	}

	return results, nil
}

// discoverServiceTypes uses DNS-SD to enumerate available service types.
func (s *Scanner) discoverServiceTypes(ctx context.Context) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dnsSDService, dns.TypePTR)
	msg.RecursionDesired = false

	responses, err := s.multicastQuery(ctx, msg)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var serviceTypes []string

	for _, resp := range responses {
		for _, rr := range append(resp.Answer, resp.Extra...) {
			if ptr, ok := rr.(*dns.PTR); ok {
				svcType := ptr.Ptr
				if !seen[svcType] {
					seen[svcType] = true
					serviceTypes = append(serviceTypes, svcType)
				}
			}
		}
	}

	return serviceTypes, nil
}

// browseService discovers instances of a specific service type.
func (s *Scanner) browseService(ctx context.Context, serviceType string) {
	if !strings.HasSuffix(serviceType, ".") {
		serviceType += "."
	}

	msg := new(dns.Msg)
	msg.SetQuestion(serviceType, dns.TypePTR)
	msg.RecursionDesired = false

	responses, err := s.multicastQuery(ctx, msg)
	if err != nil {
		if s.config.Verbose {
			log.Printf("[!] Error browsing %s: %v", serviceType, err)
		}
		return
	}

	// Collect instance names from PTR records
	var instanceNames []string
	for _, resp := range responses {
		for _, rr := range resp.Answer {
			if ptr, ok := rr.(*dns.PTR); ok {
				instanceNames = append(instanceNames, ptr.Ptr)
			}
		}
		// Also process any Additional records that came along
		s.processRecords(resp, serviceType)
	}

	// Resolve each instance for full details
	for _, instance := range instanceNames {
		s.resolveInstance(ctx, instance, serviceType)
	}
}

// resolveInstance fetches SRV, TXT, A, and AAAA records for a service instance.
func (s *Scanner) resolveInstance(ctx context.Context, instanceName string, serviceType string) {
	if !strings.HasSuffix(instanceName, ".") {
		instanceName += "."
	}

	// Query SRV and TXT together
	msg := new(dns.Msg)
	msg.SetQuestion(instanceName, dns.TypeANY)
	msg.RecursionDesired = false
	// Also add SRV and TXT questions
	msg.Question = append(msg.Question,
		dns.Question{Name: instanceName, Qtype: dns.TypeSRV, Qclass: dns.ClassINET},
		dns.Question{Name: instanceName, Qtype: dns.TypeTXT, Qclass: dns.ClassINET},
	)

	responses, err := s.multicastQuery(ctx, msg)
	if err != nil {
		if s.config.Verbose {
			log.Printf("[!] Error resolving %s: %v", instanceName, err)
		}
		return
	}

	for _, resp := range responses {
		s.processRecords(resp, serviceType)
	}
}

// processRecords extracts service information from DNS response records.
func (s *Scanner) processRecords(resp *dns.Msg, serviceType string) {
	var srvRecords []*dns.SRV
	var txtRecords []string
	aRecords := make(map[string]string)    // hostname -> IPv4
	aaaaRecords := make(map[string]string) // hostname -> IPv6
	ttlMap := make(map[string]uint32)

	allRecords := make([]dns.RR, 0)
	allRecords = append(allRecords, resp.Answer...)
	allRecords = append(allRecords, resp.Extra...)
	allRecords = append(allRecords, resp.Ns...)

	for _, rr := range allRecords {
		switch r := rr.(type) {
		case *dns.SRV:
			srvRecords = append(srvRecords, r)
			ttlMap[r.Target] = r.Hdr.Ttl
		case *dns.TXT:
			txtRecords = append(txtRecords, r.Txt...)
			ttlMap[r.Hdr.Name] = r.Hdr.Ttl
		case *dns.A:
			aRecords[r.Hdr.Name] = r.A.String()
			ttlMap[r.Hdr.Name] = r.Hdr.Ttl
		case *dns.AAAA:
			aaaaRecords[r.Hdr.Name] = r.AAAA.String()
			ttlMap[r.Hdr.Name] = r.Hdr.Ttl
		}
	}

	// Parse TXT records into key-value pairs
	txtKV := make(map[string]string)
	var rawTXT []string
	for _, txt := range txtRecords {
		txt = unescapeDNSName(txt)
		if idx := strings.IndexByte(txt, '='); idx > 0 {
			key := txt[:idx]
			value := txt[idx+1:]
			txtKV[key] = value
		} else if txt != "" {
			rawTXT = append(rawTXT, txt)
		}
	}

	// Extract service type name from FQDN like "_http._tcp.local."
	svcTypeName := extractServiceTypeName(serviceType)
	protocol := extractProtocol(serviceType)

	for _, srv := range srvRecords {
		ipv4 := aRecords[srv.Target]
		ipv6 := aaaaRecords[srv.Target]

		// Also try looking up A/AAAA via additional query if not in response
		if ipv4 == "" {
			for _, v := range aRecords {
				ipv4 = v
				break
			}
		}
		if ipv6 == "" {
			for _, v := range aaaaRecords {
				ipv6 = v
				break
			}
		}

		hostname := strings.TrimSuffix(srv.Target, ".")
		instanceName := extractInstanceName(srv.Hdr.Name)

		ttl := srv.Hdr.Ttl
		if t, ok := ttlMap[srv.Target]; ok && t > 0 {
			ttl = t
		}

		svc := model.Service{
			Port:         int(srv.Port),
			Protocol:     protocol,
			ServiceType:  svcTypeName,
			InstanceName: instanceName,
			IPv4:         ipv4,
			IPv6:         ipv6,
			Hostname:     hostname,
			TTL:          ttl,
			TXTRecords:   txtKV,
			RawTXT:       rawTXT,
		}

		s.addService(ipv4, ipv6, hostname, svc, serviceType)
	}

	// If no SRV records but we have A/AAAA records, still record
	if len(srvRecords) == 0 && (len(aRecords) > 0 || len(aaaaRecords) > 0) {
		for hostname, ipv4 := range aRecords {
			ipv6 := aaaaRecords[hostname]
			cleanHost := strings.TrimSuffix(hostname, ".")
			ttl := ttlMap[hostname]

			svc := model.Service{
				Port:         0,
				Protocol:     protocol,
				ServiceType:  svcTypeName,
				InstanceName: cleanHost,
				IPv4:         ipv4,
				IPv6:         ipv6,
				Hostname:     cleanHost,
				TTL:          ttl,
				TXTRecords:   txtKV,
				RawTXT:       rawTXT,
			}
			s.addService(ipv4, ipv6, cleanHost, svc, serviceType)
		}
	}
}

func (s *Scanner) addService(ipv4, ipv6, hostname string, svc model.Service, ptrRecord string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ip := ipv4
	if ip == "" {
		ip = ipv6
	}
	if ip == "" {
		return
	}

	asset, exists := s.assets[ip]
	if !exists {
		asset = &model.Asset{
			IP:       ip,
			Hostname: hostname,
		}
		s.assets[ip] = asset
	}

	// Deduplicate services by port + serviceType + instanceName
	svcKey := fmt.Sprintf("%d/%s/%s/%s", svc.Port, svc.Protocol, svc.ServiceType, svc.InstanceName)
	isDup := false
	for i, existing := range asset.Services {
		existKey := fmt.Sprintf("%d/%s/%s/%s", existing.Port, existing.Protocol, existing.ServiceType, existing.InstanceName)
		if svcKey == existKey {
			isDup = true
			// Merge TXT records from new into existing if existing has fewer
			if len(svc.TXTRecords) > len(existing.TXTRecords) {
				asset.Services[i] = svc
			}
			break
		}
	}
	if !isDup {
		asset.Services = append(asset.Services, svc)
	}

	// Add PTR record
	if ptrRecord != "" {
		found := false
		for _, p := range asset.PTRRecords {
			if p == ptrRecord {
				found = true
				break
			}
		}
		if !found {
			asset.PTRRecords = append(asset.PTRRecords, ptrRecord)
		}
	}
}

// multicastQuery sends an mDNS query and collects responses.
func (s *Scanner) multicastQuery(ctx context.Context, msg *dns.Msg) ([]*dns.Msg, error) {
	// Determine multicast address
	addr, err := net.ResolveUDPAddr("udp4", mdnsAddr4)
	if err != nil {
		return nil, fmt.Errorf("resolve multicast addr: %w", err)
	}

	// Find appropriate interface
	var iface *net.Interface
	if s.config.Interface != "" {
		iface, err = net.InterfaceByName(s.config.Interface)
		if err != nil {
			return nil, fmt.Errorf("interface %s: %w", s.config.Interface, err)
		}
	} else {
		iface, err = findSuitableInterface(s.config.CIDR)
		if err != nil {
			// Try without binding to specific interface
			iface = nil
		}
	}

	// Create UDP connection
	var conn *net.UDPConn
	if iface != nil {
		ifAddrs, _ := iface.Addrs()
		var localAddr *net.UDPAddr
		for _, a := range ifAddrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				localAddr = &net.UDPAddr{IP: ipnet.IP, Port: 0}
				break
			}
		}
		if localAddr != nil {
			conn, err = net.ListenUDP("udp4", localAddr)
		} else {
			conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		}
	} else {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	}
	if err != nil {
		return nil, fmt.Errorf("listen UDP: %w", err)
	}
	defer conn.Close()

	// Set timeouts
	timeout := s.config.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}

	// Serialize and send the query
	buf, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}

	_, err = conn.WriteToUDP(buf, addr)
	if err != nil {
		return nil, fmt.Errorf("send query: %w", err)
	}

	// Collect responses
	var responses []*dns.Msg
	deadline := time.Now().Add(timeout)
	conn.SetReadDeadline(deadline)

	responseBuf := make([]byte, 65536)
	for {
		select {
		case <-ctx.Done():
			return responses, nil
		default:
		}

		n, _, err := conn.ReadFromUDP(responseBuf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				break
			}
			continue
		}

		resp := new(dns.Msg)
		if err := resp.Unpack(responseBuf[:n]); err != nil {
			continue
		}

		responses = append(responses, resp)
	}

	return responses, nil
}

// Also listen on mDNS port 5353 for unsolicited responses
func (s *Scanner) listenMDNS(ctx context.Context, wg *sync.WaitGroup, serviceType string) {
	defer wg.Done()

	addr, err := net.ResolveUDPAddr("udp4", mdnsAddr4)
	if err != nil {
		return
	}

	var iface *net.Interface
	if s.config.Interface != "" {
		iface, _ = net.InterfaceByName(s.config.Interface)
	}

	var conn *net.UDPConn
	if iface != nil {
		conn, err = net.ListenMulticastUDP("udp4", iface, addr)
	} else {
		conn, err = net.ListenMulticastUDP("udp4", nil, addr)
	}
	if err != nil {
		return
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(s.config.Timeout))

	buf := make([]byte, 65536)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}

		resp := new(dns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			continue
		}

		s.processRecords(resp, serviceType)
	}
}

// filterResults filters discovered assets by CIDR and port range.
func (s *Scanner) filterResults() []*model.Asset {
	s.mu.Lock()
	defer s.mu.Unlock()

	var results []*model.Asset

	for _, asset := range s.assets {
		ip := net.ParseIP(asset.IP)
		if ip == nil {
			continue
		}

		// Filter by CIDR
		if s.config.CIDR != "" && !netutil.ContainsIP(s.config.CIDR, ip) {
			continue
		}

		// Filter services by port range
		if len(s.config.Ports) > 0 {
			var filteredServices []model.Service
			for _, svc := range asset.Services {
				if svc.Port == 0 || s.config.Ports[svc.Port] {
					filteredServices = append(filteredServices, svc)
				}
			}
			if len(filteredServices) == 0 {
				continue
			}
			asset.Services = filteredServices
		}

		results = append(results, asset)
	}

	return results
}

// findSuitableInterface finds a network interface matching the CIDR.
func findSuitableInterface(cidr string) (*net.Interface, error) {
	if cidr == "" {
		return nil, fmt.Errorf("no CIDR specified")
	}

	_, targetNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok {
				if targetNet.Contains(ipnet.IP) || ipnet.Contains(targetNet.IP) {
					return &iface, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("no suitable interface found for %s", cidr)
}

// extractServiceTypeName extracts a human-readable service name from mDNS service type.
func extractServiceTypeName(serviceType string) string {
	// _http._tcp.local. -> http
	st := strings.TrimSuffix(serviceType, ".")
	parts := strings.Split(st, ".")
	if len(parts) >= 1 {
		name := parts[0]
		name = strings.TrimPrefix(name, "_")
		return name
	}
	return serviceType
}

// extractProtocol extracts protocol from service type.
func extractProtocol(serviceType string) string {
	if strings.Contains(serviceType, "._tcp.") || strings.HasSuffix(serviceType, "._tcp") {
		return "tcp"
	}
	if strings.Contains(serviceType, "._udp.") || strings.HasSuffix(serviceType, "._udp") {
		return "udp"
	}
	return "tcp"
}

// extractInstanceName extracts instance name from a fully qualified instance name.
func extractInstanceName(fqdn string) string {
	// "My Device._http._tcp.local." -> "My Device"
	fqdn = strings.TrimSuffix(fqdn, ".")
	parts := strings.SplitN(fqdn, "._", 2)
	name := fqdn
	if len(parts) >= 1 {
		name = parts[0]
	}
	// Unescape DNS name encoding (e.g., \231\154\132 -> UTF-8 bytes)
	name = unescapeDNSName(name)
	return name
}

// unescapeDNSName converts DNS escaped sequences (\DDD octal or \X literal) to UTF-8 string.
func unescapeDNSName(s string) string {
	var buf []byte
	i := 0
	for i < len(s) {
		if s[i] == '\\' && i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			// Decimal escape: \DDD
			val := (int(s[i+1]-'0') * 100) + (int(s[i+2]-'0') * 10) + int(s[i+3]-'0')
			buf = append(buf, byte(val))
			i += 4
		} else if s[i] == '\\' && i+1 < len(s) {
			// Literal escape: \X
			buf = append(buf, s[i+1])
			i += 2
		} else {
			buf = append(buf, s[i])
			i++
		}
	}
	return string(buf)
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// getCommonServiceTypes returns a list of common mDNS service types to query.
func getCommonServiceTypes() []string {
	return []string{
		"_http._tcp.local.",
		"_https._tcp.local.",
		"_workstation._tcp.local.",
		"_smb._tcp.local.",
		"_afpovertcp._tcp.local.",
		"_device-info._tcp.local.",
		"_ssh._tcp.local.",
		"_sftp-ssh._tcp.local.",
		"_ftp._tcp.local.",
		"_telnet._tcp.local.",
		"_printer._tcp.local.",
		"_ipp._tcp.local.",
		"_ipps._tcp.local.",
		"_pdl-datastream._tcp.local.",
		"_scanner._tcp.local.",
		"_airplay._tcp.local.",
		"_raop._tcp.local.",
		"_spotify-connect._tcp.local.",
		"_googlecast._tcp.local.",
		"_companion-link._tcp.local.",
		"_homekit._tcp.local.",
		"_hap._tcp.local.",
		"_mqtt._tcp.local.",
		"_coap._udp.local.",
		"_nfs._tcp.local.",
		"_webdav._tcp.local.",
		"_daap._tcp.local.",
		"_dacp._tcp.local.",
		"_rdp._tcp.local.",
		"_vnc._tcp.local.",
		"_rfb._tcp.local.",
		"_net-assistant._udp.local.",
		"_sleep-proxy._udp.local.",
		"_qdiscover._tcp.local.",
		"_adisk._tcp.local.",
		"_airport._tcp.local.",
		"_mysql._tcp.local.",
		"_postgresql._tcp.local.",
		"_redis._tcp.local.",
		"_mongodb._tcp.local.",
		"_elasticsearch._tcp.local.",
	}
}
