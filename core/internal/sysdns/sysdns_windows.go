//go:build windows

package sysdns

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ThroneCore/internal/netmon"
	"ThroneCore/internal/winipcfg"

	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	// Windows System DNS listens on both loopbacks: an adapter's IPv6 DNS left alone would answer past the proxy.
	address4 = "127.0.0.1"
	address6 = "::1"
	// Must match kCoreSupervisorDnsRestoreMarker in src/engine/supervisor/CoreSupervisor.cpp.
	restoreFailedMarker = "The system DNS could not be restored on: "

	tcpip4Interfaces = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`
	tcpip6Interfaces = `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\`

	// STILL_ACTIVE, the exit code of a process that has not exited.
	stillActive = 259

	restoreAttempts   = 3
	restoreAttemptGap = 500 * time.Millisecond
	retryFirstDelay   = 5 * time.Second
	retryMaxDelay     = time.Minute
)

// adapter is what one network adapter had before it was pointed at the loopback listeners.
type adapter struct {
	Name string `json:"name"`
	// The static NameServer values from the registry; empty means the servers came from DHCP or router advertisements.
	V4 string `json:"v4"`
	V6 string `json:"v6"`
	// Whether IPv6 was pointed, so a release never touches an IPv6 setting it left alone.
	PointedV6 bool `json:"pointedV6,omitempty"`
	// The servers the adapter actually used, for lookups that must reach the physical network.
	Resolvers []string `json:"resolvers,omitempty"`
}

// record is written before every change, so whatever a dead core left behind can be put back by the next one.
type record struct {
	PID      int                `json:"pid"`
	Exe      string             `json:"exe"`
	Adapters map[string]adapter `json:"adapters,omitempty"`
}

var (
	mu        sync.Mutex
	owned     record
	prepared  bool
	monitor   tun.DefaultInterfaceMonitor
	callback  *list.Element[tun.DefaultInterfaceUpdateCallback]
	followGen int
	// The servers the default adapter used before Prepare, standing in for sing-box's `local`, which would read the loopback.
	underlying []netip.Addr
)

func stateFile() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Throne", "system-dns.json")
}

// Prepare checks the core may change the adapters and that both listeners can bind; on error the system DNS is left alone.
func Prepare() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("the core is not running as administrator")
	}
	mu.Lock()
	defer mu.Unlock()
	followGen++
	leftovers := restoreStaleLocked()
	owned.PID = os.Getpid()
	owned.Exe = selfName()
	for guid, previous := range leftovers {
		if owned.Adapters == nil {
			owned.Adapters = map[string]adapter{}
		}
		owned.Adapters[guid] = previous
	}
	if err := saveLocked(); err != nil {
		return err
	}
	underlying = defaultResolversLocked()
	if err := probe(); err != nil {
		return err
	}
	prepared = true
	return nil
}

// AdjustInbound replaces every `local` DNS server with the servers the default adapter used before it was pointed at the
// loopback: `local` reads the adapter's DNS, and would send each query straight back to the System DNS listener.
func AdjustInbound(options *option.Options) {
	mu.Lock()
	servers := slices.Clone(underlying)
	mu.Unlock()
	if options.DNS == nil {
		return
	}
	for i, server := range options.DNS.Servers {
		if server.Type != "local" {
			continue
		}
		if len(servers) == 0 {
			log.Println("system DNS: no DNS server of the physical network is known, so `" + server.Tag + "` may loop through the System DNS listener")
			continue
		}
		var raw option.RawLocalDNSServerOptions
		switch local := server.Options.(type) {
		case *option.LocalDNSServerOptions:
			raw = local.RawLocalDNSServerOptions
		case option.LocalDNSServerOptions:
			raw = local.RawLocalDNSServerOptions
		}
		options.DNS.Servers[i] = option.DNSServerOptions{
			Type: "udp",
			Tag:  server.Tag,
			Options: &option.RemoteDNSServerOptions{
				RawLocalDNSServerOptions: raw,
				DNSServerAddressOptions:  option.DNSServerAddressOptions{Server: servers[0].String(), ServerPort: 53},
			},
		}
		log.Println("system DNS: `"+server.Tag+"` uses", servers[0], "instead of the system resolver")
	}
}

// Apply points every adapter that is up at the loopback listeners, and adapters that come up later on each default
// interface change.
func Apply(interfaceMonitor tun.DefaultInterfaceMonitor) error {
	mu.Lock()
	defer mu.Unlock()
	if !prepared {
		return errors.New("not prepared")
	}
	monitor = interfaceMonitor
	followGen++
	gen := followGen
	if monitor != nil {
		callback = monitor.RegisterCallback(func(*control.Interface, int) {
			go follow(gen)
		})
	}
	err := followLocked(true)
	flushResolverCache()
	return err
}

// Release puts back every adapter Apply changed; it is a no-op when nothing was changed.
// What it cannot put back is retried in the background until it succeeds or the next Prepare takes the adapters over.
func Release() {
	mu.Lock()
	defer mu.Unlock()
	followGen++
	if monitor != nil && callback != nil {
		monitor.UnregisterCallback(callback)
	}
	monitor, callback = nil, nil
	prepared = false
	underlying = nil
	if owned.PID == 0 {
		return
	}
	failed, err := releaseLocked()
	flushResolverCache()
	if err == nil {
		return
	}
	log.Println("system DNS:", err)
	if len(failed) > 0 {
		fmt.Println(restoreFailedMarker + strings.Join(failed, ", "))
	}
	go retryRelease(followGen)
}

// RestoreStale undoes what a core that died without Release left in the system DNS.
func RestoreStale() {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	// What cannot be put back stays recorded for the next core.
	restoreStaleLocked()
}

// PreviousResolvers returns what the adapter with this index used before it was pointed at the loopback, or nil.
func PreviousResolvers(index int) []netip.Addr {
	luid, err := winipcfg.LUIDFromIndex(uint32(index))
	if err != nil {
		return nil
	}
	guid, err := luid.GUID()
	if err != nil {
		return nil
	}
	mu.Lock()
	defer mu.Unlock()
	previous, ok := owned.Adapters[guid.String()]
	if !ok {
		return nil
	}
	return parseAddrs(previous.Resolvers)
}

func follow(gen int) {
	mu.Lock()
	defer mu.Unlock()
	if gen != followGen {
		return
	}
	if err := followLocked(false); err != nil {
		log.Println("system DNS:", err)
	}
	flushResolverCache()
}

// followLocked points every adapter that is up and not pointed yet; only a failure on the default adapter is an error.
// repoint also covers adapters kept from a failed release, whose current servers are unknown.
func followLocked(repoint bool) error {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return E.Cause(err, "list the network adapters")
	}
	var own []string
	if monitor != nil {
		own = monitor.MyInterfaces()
	}
	defaultIndex := -1
	if ifc := netmon.DefaultInterface(); ifc != nil {
		defaultIndex = ifc.Index
	}
	var defaultErr error
	for _, it := range adapters {
		if it.OperStatus != winipcfg.IfOperStatusUp || it.IfType == winipcfg.IfTypeSoftwareLoopback ||
			slices.Contains(own, it.FriendlyName()) {
			continue
		}
		guid := it.AdapterName()
		if previous, pointed := owned.Adapters[guid]; pointed {
			if repoint {
				err = repointLocked(it, previous)
			}
		} else {
			err = pointLocked(it)
		}
		if err == nil {
			continue
		}
		if int(it.IfIndex) == defaultIndex {
			defaultErr = E.Cause(err, "point ", it.FriendlyName())
		} else {
			log.Println("system DNS: point", it.FriendlyName()+":", err)
		}
	}
	return defaultErr
}

func pointLocked(it *winipcfg.IPAdapterAddresses) error {
	guid := it.AdapterName()
	previous := adapter{
		Name:      it.FriendlyName(),
		V4:        readNameServer(tcpip4Interfaces, guid),
		V6:        readNameServer(tcpip6Interfaces, guid),
		PointedV6: it.Flags&winipcfg.IPAAFlagIpv6Enabled != 0,
	}
	for dns := it.FirstDNSServerAddress; dns != nil; dns = dns.Next {
		if addr, ok := netip.AddrFromSlice(dns.Address.IP()); ok && usable(addr.Unmap()) {
			previous.Resolvers = append(previous.Resolvers, addr.Unmap().String())
		}
	}
	if owned.Adapters == nil {
		owned.Adapters = map[string]adapter{}
	}
	owned.Adapters[guid] = previous
	if err := saveLocked(); err != nil {
		delete(owned.Adapters, guid)
		return err
	}
	if err := setNameServer(it.LUID, guid, false, address4); err != nil {
		// Nothing was changed yet, so there is nothing to put back.
		delete(owned.Adapters, guid)
		_ = saveLocked()
		return err
	}
	if previous.PointedV6 {
		if err := setNameServer(it.LUID, guid, true, address6); err != nil {
			log.Println("system DNS: point the IPv6 DNS of", previous.Name+":", err)
		}
	}
	return nil
}

func repointLocked(it *winipcfg.IPAdapterAddresses, previous adapter) error {
	if err := setNameServer(it.LUID, it.AdapterName(), false, address4); err != nil {
		return err
	}
	if previous.PointedV6 {
		return setNameServer(it.LUID, it.AdapterName(), true, address6)
	}
	return nil
}

// releaseLocked returns the adapters it could not put back; the record stays under this PID while anything is left,
// so the next core finishes the job once this process is gone.
func releaseLocked() ([]string, error) {
	var (
		errs   []error
		failed []string
	)
	for guid, previous := range owned.Adapters {
		if err := restoreLocked(guid, previous); err != nil {
			errs = append(errs, E.Cause(err, "restore ", previous.Name))
			failed = append(failed, previous.Name)
		}
	}
	if len(owned.Adapters) == 0 {
		removeRecordLocked()
		owned = record{}
		return nil, nil
	}
	if err := saveLocked(); err != nil {
		errs = append(errs, err)
	}
	slices.Sort(failed)
	return failed, E.Errors(errs...)
}

func retryRelease(gen int) {
	delay := retryFirstDelay
	for {
		time.Sleep(delay)
		delay = min(delay*2, retryMaxDelay)
		mu.Lock()
		if gen != followGen || owned.PID == 0 {
			mu.Unlock()
			return
		}
		_, err := releaseLocked()
		flushResolverCache()
		mu.Unlock()
		if err == nil {
			log.Println("system DNS: restored")
			return
		}
	}
}

func restoreLocked(guid string, previous adapter) error {
	var err error
	for attempt := range restoreAttempts {
		if attempt > 0 {
			time.Sleep(restoreAttemptGap)
		}
		if err = putBack(guid, previous); err != nil {
			if errors.Is(err, errAdapterGone) {
				log.Println("system DNS:", previous.Name, "no longer exists, so its DNS servers are not restored")
				err = nil
			} else {
				continue
			}
		}
		delete(owned.Adapters, guid)
		if saveErr := saveLocked(); saveErr != nil {
			log.Println("system DNS:", saveErr)
		}
		return nil
	}
	return err
}

var errAdapterGone = errors.New("the adapter no longer exists")

// putBack reads the registry back: only what it holds afterwards proves the change was committed.
func putBack(guid string, previous adapter) error {
	windowsGUID, err := windows.GUIDFromString(guid)
	if err != nil {
		return err
	}
	luid, err := winipcfg.LUIDFromGUID(&windowsGUID)
	if err != nil {
		return errAdapterGone
	}
	if err = setNameServer(luid, guid, false, previous.V4); err != nil {
		return err
	}
	if current := readNameServer(tcpip4Interfaces, guid); !sameServers(current, previous.V4) {
		return E.New("the IPv4 servers read back as [", current, "]")
	}
	if previous.PointedV6 {
		if err = setNameServer(luid, guid, true, previous.V6); err != nil {
			return err
		}
		if current := readNameServer(tcpip6Interfaces, guid); !sameServers(current, previous.V6) {
			return E.New("the IPv6 servers read back as [", current, "]")
		}
	}
	return nil
}

// restoreStaleLocked replays the record of a dead core and returns the adapters it could not put back.
func restoreStaleLocked() map[string]adapter {
	stored, err := loadRecord()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Println("system DNS:", err)
		}
		return nil
	}
	if stored.PID == os.Getpid() || alive(stored.PID, stored.Exe) {
		return nil
	}
	for guid, previous := range stored.Adapters {
		if err = putBack(guid, previous); err != nil && !errors.Is(err, errAdapterGone) {
			log.Println("system DNS: restore", previous.Name+":", err)
			continue
		}
		delete(stored.Adapters, guid)
	}
	flushResolverCache()
	if len(stored.Adapters) == 0 {
		if err = os.Remove(stateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Println("system DNS:", err)
		}
		return nil
	}
	if err = writeRecord(stored); err != nil {
		log.Println("system DNS:", err)
	}
	return stored.Adapters
}

// setNameServer sets only the adapter's DNS servers for one family, leaving its search list and other settings alone;
// an empty value hands the adapter back to DHCP or router advertisements.
func setNameServer(luid winipcfg.LUID, guid string, ipv6 bool, value string) error {
	windowsGUID, err := windows.GUIDFromString(guid)
	if err != nil {
		return err
	}
	value = normalizeServers(value)
	nameServer, err := windows.UTF16PtrFromString(value)
	if err != nil {
		return err
	}
	settings := &winipcfg.DnsInterfaceSettings{
		Version:    winipcfg.DnsInterfaceSettingsVersion1,
		Flags:      winipcfg.DnsInterfaceSettingsFlagNameserver,
		NameServer: nameServer,
	}
	if ipv6 {
		settings.Flags |= winipcfg.DnsInterfaceSettingsFlagIPv6
	}
	err = winipcfg.SetInterfaceDnsSettings(windowsGUID, settings)
	if err == nil || !errors.Is(err, windows.ERROR_PROC_NOT_FOUND) {
		return err
	}
	// Before Windows 10 1809.
	return netshSetNameServer(luid, ipv6, value)
}

func netshSetNameServer(luid winipcfg.LUID, ipv6 bool, value string) error {
	family, familyName := winipcfg.AddressFamily(windows.AF_INET), "ipv4"
	if ipv6 {
		family, familyName = windows.AF_INET6, "ipv6"
	}
	row, err := luid.IPInterface(family)
	if err != nil {
		return err
	}
	index := strconv.FormatUint(uint64(row.InterfaceIndex), 10)
	servers := strings.Split(value, ",")
	if value == "" {
		return netsh("interface", familyName, "set", "dnsservers", "name="+index, "source=dhcp")
	}
	if err = netsh("interface", familyName, "set", "dnsservers", "name="+index, "source=static", "address="+servers[0], "validate=no"); err != nil {
		return err
	}
	for _, server := range servers[1:] {
		if err = netsh("interface", familyName, "add", "dnsservers", "name="+index, "address="+server, "validate=no"); err != nil {
			return err
		}
	}
	return nil
}

func netsh(args ...string) error {
	system32, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	cmd := exec.Command(filepath.Join(system32, "netsh.exe"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return E.Cause(err, "netsh: ", strings.TrimSpace(string(output)))
	}
	return nil
}

func readNameServer(base, guid string) string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, base+guid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	value, _, err := key.GetStringValue("NameServer")
	if err != nil {
		return ""
	}
	return normalizeServers(value)
}

// normalizeServers turns the registry's comma- or space-separated list into the comma-separated form the API takes.
func normalizeServers(value string) string {
	return strings.Join(strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }), ",")
}

func sameServers(a, b string) bool {
	return normalizeServers(a) == normalizeServers(b)
}

// defaultResolversLocked reads the servers of the default adapter, or of a recorded one a dead core left pointed.
func defaultResolversLocked() []netip.Addr {
	ifc := netmon.DefaultInterface()
	if ifc == nil {
		return nil
	}
	luid, err := winipcfg.LUIDFromIndex(uint32(ifc.Index))
	if err != nil {
		return nil
	}
	if guid, err := luid.GUID(); err == nil {
		if previous, ok := owned.Adapters[guid.String()]; ok {
			return parseAddrs(previous.Resolvers)
		}
	}
	servers, err := luid.DNS()
	if err != nil {
		return nil
	}
	var resolvers []netip.Addr
	for _, server := range servers {
		if server = server.Unmap(); usable(server) && !slices.Contains(resolvers, server) {
			resolvers = append(resolvers, server)
		}
	}
	return resolvers
}

func usable(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	// Windows lists fec0::/10 site-local resolvers when no IPv6 one is configured.
	return !addr.Is6() || addr.As16()[0] != 0xfe || addr.As16()[1]&0xc0 != 0xc0
}

func parseAddrs(values []string) []netip.Addr {
	var addrs []netip.Addr
	for _, value := range values {
		if addr, err := netip.ParseAddr(value); err == nil {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// probe binds both listeners for UDP and TCP, so success means the inbounds will start.
func probe() error {
	for _, address := range []string{address4, address6} {
		hostPort := net.JoinHostPort(address, "53")
		packetConn, err := net.ListenPacket("udp", hostPort)
		if err != nil {
			return E.Cause(err, "listen on ", hostPort)
		}
		packetConn.Close()
		listener, err := net.Listen("tcp", hostPort)
		if err != nil {
			return E.Cause(err, "listen on ", hostPort)
		}
		listener.Close()
	}
	return nil
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flushResolverCache drops answers cached before the switch, which would otherwise outlive it.
func flushResolverCache() {
	if procDnsFlushResolverCache.Find() != nil {
		return
	}
	_, _, _ = procDnsFlushResolverCache.Call()
}

func saveLocked() error {
	return writeRecord(owned)
}

func removeRecordLocked() {
	// A later core may have taken the file over since.
	if stored, err := loadRecord(); err != nil || stored.PID != os.Getpid() {
		return
	}
	if err := os.Remove(stateFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Println("system DNS:", err)
	}
}

func loadRecord() (record, error) {
	var stored record
	data, err := os.ReadFile(stateFile())
	if err != nil {
		return stored, err
	}
	return stored, json.Unmarshal(data, &stored)
}

func writeRecord(stored record) error {
	path := stateFile()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	temp := path + ".tmp"
	if err = os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

func selfName() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return strings.ToLower(filepath.Base(exe))
}

// alive also matches the executable name: the record survives reboots, where its PID often belongs to someone else.
func alive(pid int, exe string) bool {
	if pid <= 0 {
		return false
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(handle)
	var code uint32
	if err = windows.GetExitCodeProcess(handle, &code); err != nil || code != stillActive {
		return false
	}
	if exe == "" {
		return true
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buffer))
	if err = windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return true
	}
	return strings.EqualFold(filepath.Base(windows.UTF16ToString(buffer[:size])), exe)
}
