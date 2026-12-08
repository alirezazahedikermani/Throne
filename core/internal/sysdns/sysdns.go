package sysdns

import (
	"encoding/json"
	"slices"

	"github.com/sagernet/sing-box/option"
)

const (
	// Address is a lo0 alias: a query the system resolver scopes to the physical interface still loops back to it.
	Address = "127.0.0.53"
	// InboundTag names generate.cpp's DNS inbound on Address; the core moves it behind a pf redirect from port 53.
	InboundTag = "dns-system"
	// The IPv6 twin of InboundTag on Windows; must match tags::dnsSystem6 in include/configs/generate_internal.h.
	InboundTag6 = InboundTag + "-v6"
)

// Requested reports whether the core config carries the System DNS inbound: on Windows it is the only switch, as the GUI
// writes it only while System DNS is on.
func Requested(config []byte) bool {
	var parsed struct {
		Inbounds []struct {
			Tag string `json:"tag"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(config, &parsed) != nil {
		return false
	}
	for _, inbound := range parsed.Inbounds {
		if inbound.Tag == InboundTag {
			return true
		}
	}
	return false
}

// DropInbounds removes the System DNS inbounds when Prepare failed, so the profile still starts without them.
func DropInbounds(options *option.Options) {
	options.Inbounds = slices.DeleteFunc(options.Inbounds, func(inbound option.Inbound) bool {
		return inbound.Tag == InboundTag || inbound.Tag == InboundTag6
	})
}
