//go:build windows

package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/log"
	"golang.org/x/sys/windows"
)

var (
	fwpmLayerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	fwpmLayerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	wfpAuthConnectLayers = []struct {
		label string
		guid  windows.GUID
	}{
		{label: "v4", guid: fwpmLayerALEAuthConnectV4},
		{label: "v6", guid: fwpmLayerALEAuthConnectV6},
	}
	fwpmConditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
	fwpmConditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	fwpmConditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
)

const (
	fwpActionPermit                = 0x00001002
	fwpActionBlock                 = 0x00001001
	fwpMatchEqual                  = 0
	fwpMatchNotEqual               = 10
	fwpConditionValueTypeUInt8     = 1
	fwpConditionValueTypeUInt16    = 2
	fwpConditionValueTypeBLOB      = 12
	fwpmSessionFlagDynamic         = 0x00000001
	fwpmFilterFlagClearActionRight = 0x00000008
	fwpEmptyValue                  = 0
)

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           uint32
}

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmSublayer0 struct {
	sublayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
}

type fwpByteBlob struct {
	size uint32
	data *byte
}

type fwpmFilter0 struct {
	filterKey          windows.GUID
	displayData        fwpmDisplayData0
	flags              uint32
	providerKey        *windows.GUID
	providerData       fwpByteBlob
	layerKey           windows.GUID
	sublayerKey        windows.GUID
	weight             fwpValue0
	numConditions      uint32
	conditions         *fwpmFilterCondition0
	action             fwpmAction0
	providerContextKey [2]uint64 // union { UINT64 rawContext; GUID providerContextKey; } (align 8, size 16)
	reserved           *windows.GUID
	filterId           uint64
	effectiveWeight    fwpValue0
}

type fwpValue0 struct {
	valueType uint32
	value     uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpConditionValue0
}

type fwpConditionValue0 struct {
	valueType uint32
	value     uintptr
}

type fwpmAction0 struct {
	actionType uint32
	padding    [16]byte
}

var (
	fwpuclnt                      = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0          = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0            = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteByKey0    = fwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmSubLayerDeleteByKey0  = fwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmGetAppIdFromFileName0 = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = fwpuclnt.NewProc("FwpmFreeMemory0")

	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")

	ole32            = windows.NewLazySystemDLL("ole32.dll")
	procCoCreateGuid = ole32.NewProc("CoCreateGuid")
)

// Indirection hooks for WFP Win32 syscalls so unit tests can verify V4+V6
// filter construction, teardown, and rollback deterministically without BFE.
var (
	fwpmEngineOpenFn = func(session *fwpmSession0) (uintptr, uintptr) {
		var engine uintptr
		r, _, _ := procFwpmEngineOpen0.Call(0, 10, 0, uintptr(unsafe.Pointer(session)), uintptr(unsafe.Pointer(&engine))) // 10 = RPC_C_AUTHN_WINNT
		return engine, r
	}
	fwpmEngineCloseFn = func(engine uintptr) {
		procFwpmEngineClose0.Call(engine)
	}
	fwpmSubLayerAddFn = func(engine uintptr, sublayer *fwpmSublayer0) uintptr {
		r, _, _ := procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(sublayer)), 0)
		return r
	}
	fwpmSubLayerDeleteByKeyFn = func(engine uintptr, key *windows.GUID) {
		procFwpmSubLayerDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(key)))
	}
	fwpmFilterAddFn = func(engine uintptr, filter *fwpmFilter0) (uint64, uintptr) {
		var filterId uint64
		r, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&filterId)))
		return filterId, r
	}
	fwpmFilterDeleteByKeyFn = func(engine uintptr, key *windows.GUID) {
		procFwpmFilterDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(key)))
	}
	getWfpAppIDFn  = getWfpAppID
	freeWfpAppIDFn = freeWfpAppID
	newGUIDFn      = newGUID
)

type WfpBypass struct {
	engine      uintptr
	sublayerKey windows.GUID
	filterKeys  []windows.GUID
}

var (
	wfpBypassMu     sync.Mutex
	globalWfpBypass *WfpBypass
)

func InitWfpBypass() error {
	wfpBypassMu.Lock()
	defer wfpBypassMu.Unlock()
	return initWfpBypassLocked()
}

func initWfpBypassLocked() error {
	if globalWfpBypass != nil {
		return nil
	}
	name, err := windows.UTF16PtrFromString("Lux TUN Bypass")
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString(session name): %w", err)
	}
	desc, err := windows.UTF16PtrFromString("Permits excluded processes to bypass TUN")
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString(session desc): %w", err)
	}
	session := &fwpmSession0{
		displayData: fwpmDisplayData0{name: name, description: desc},
		flags:       fwpmSessionFlagDynamic,
	}
	engine, r := fwpmEngineOpenFn(session)
	runtime.KeepAlive(name)
	runtime.KeepAlive(desc)
	if r != 0 {
		return fmt.Errorf("FwpmEngineOpen0 failed: 0x%08x", r)
	}
	sublayerKey := newGUIDFn()
	sublayerName, err := windows.UTF16PtrFromString("Lux Bypass Sublayer")
	if err != nil {
		fwpmEngineCloseFn(engine)
		return fmt.Errorf("UTF16PtrFromString(sublayer name): %w", err)
	}
	sublayer := &fwpmSublayer0{
		sublayerKey: sublayerKey,
		displayData: fwpmDisplayData0{name: sublayerName},
		weight:      0xFFFF,
	}
	r = fwpmSubLayerAddFn(engine, sublayer)
	runtime.KeepAlive(sublayerName)
	if r != 0 {
		fwpmEngineCloseFn(engine)
		return fmt.Errorf("FwpmSubLayerAdd0 failed: 0x%08x", r)
	}
	globalWfpBypass = &WfpBypass{engine: engine, sublayerKey: sublayerKey}
	return nil
}

func AddProcessBypass(exePath string) error {
	return AddProcessBypassWithProtocol(exePath, constants.RuleProtocolAny)
}

func AddProcessBypassWithProtocol(exePath string, proto constants.RuleProtocol) error {
	wfpBypassMu.Lock()
	defer wfpBypassMu.Unlock()
	return addProcessBypassWithProtocolLocked(exePath, proto)
}

func addProcessBypassWithProtocolLocked(exePath string, proto constants.RuleProtocol) error {
	var protoLabel string
	var ipProto uintptr
	switch proto {
	case constants.RuleProtocolAny:
		protoLabel = "any"
	case constants.RuleProtocolTCP:
		protoLabel = "tcp"
		ipProto = 6 // IPPROTO_TCP
	case constants.RuleProtocolUDP:
		protoLabel = "udp"
		ipProto = 17 // IPPROTO_UDP
	default:
		return fmt.Errorf("unsupported WFP bypass protocol %q", proto)
	}

	if globalWfpBypass == nil {
		return fmt.Errorf("WFP bypass not initialized")
	}

	appID, err := getWfpAppIDFn(exePath)
	if err != nil {
		return fmt.Errorf("getWfpAppID(%q): %w", exePath, err)
	}
	defer freeWfpAppIDFn(appID)

	var conditions [2]fwpmFilterCondition0
	conditions[0] = fwpmFilterCondition0{
		fieldKey:  fwpmConditionALEAppID,
		matchType: fwpMatchEqual,
		conditionValue: fwpConditionValue0{
			valueType: fwpConditionValueTypeBLOB,
			value:     uintptr(unsafe.Pointer(appID)),
		},
	}
	numConditions := uint32(1)
	if ipProto != 0 {
		conditions[1] = fwpmFilterCondition0{
			fieldKey:  fwpmConditionIPProtocol,
			matchType: fwpMatchEqual,
			conditionValue: fwpConditionValue0{
				valueType: fwpConditionValueTypeUInt8,
				value:     ipProto,
			},
		}
		numConditions = 2
	}

	var addedKeys []windows.GUID
	var addedIDs []uint64
	for _, layer := range wfpAuthConnectLayers {
		filterKey := newGUIDFn()
		filterName, err := windows.UTF16PtrFromString(fmt.Sprintf("Lux Bypass (%s/%s): %s", protoLabel, layer.label, filepath.Base(exePath)))
		if err != nil {
			for _, k := range addedKeys {
				key := k
				fwpmFilterDeleteByKeyFn(globalWfpBypass.engine, &key)
			}
			return fmt.Errorf("UTF16PtrFromString(filter name %s): %w", layer.label, err)
		}
		weight := fwpValue0{valueType: fwpEmptyValue}
		filter := &fwpmFilter0{
			filterKey:   filterKey,
			displayData: fwpmDisplayData0{name: filterName},
			// Clear action right (hard/veto permit) so explicit process permits in
			// our 0xFFFF sublayer override ApplyUdpBlock's lower-weight 0x8000 block sublayer.
			flags:         fwpmFilterFlagClearActionRight,
			layerKey:      layer.guid,
			sublayerKey:   globalWfpBypass.sublayerKey,
			weight:        weight,
			numConditions: numConditions,
			conditions:    &conditions[0],
			action:        fwpmAction0{actionType: fwpActionPermit},
		}
		filterId, r := fwpmFilterAddFn(globalWfpBypass.engine, filter)
		runtime.KeepAlive(filterName)
		runtime.KeepAlive(&conditions)
		if r != 0 {
			for _, k := range addedKeys {
				key := k
				fwpmFilterDeleteByKeyFn(globalWfpBypass.engine, &key)
			}
			return fmt.Errorf("FwpmFilterAdd0 failed for %q (%s/%s): 0x%08x", exePath, protoLabel, layer.label, r)
		}
		addedKeys = append(addedKeys, filterKey)
		addedIDs = append(addedIDs, filterId)
	}
	globalWfpBypass.filterKeys = append(globalWfpBypass.filterKeys, addedKeys...)
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "WFP bypass: added %s permit (v4+v6) for %v (filterIds=%v)"), protoLabel, filepath.Base(exePath), addedIDs)
	return nil
}

func CloseWfpBypass() {
	wfpBypassMu.Lock()
	defer wfpBypassMu.Unlock()
	closeWfpBypassLocked()
}

func closeWfpBypassLocked() {
	if globalWfpBypass == nil {
		return
	}
	for _, key := range globalWfpBypass.filterKeys {
		k := key
		fwpmFilterDeleteByKeyFn(globalWfpBypass.engine, &k)
	}
	k := globalWfpBypass.sublayerKey
	fwpmSubLayerDeleteByKeyFn(globalWfpBypass.engine, &k)
	fwpmEngineCloseFn(globalWfpBypass.engine)
	globalWfpBypass.filterKeys = nil
	globalWfpBypass = nil
	log.Infoln("%s", log.FormatLog(log.ExecutorPrefix, "WFP bypass: closed"))
}

type WfpUdpBlock struct {
	engine      uintptr
	sublayerKey windows.GUID
	filterKeys  []windows.GUID
}

var (
	udpBlockMu        sync.Mutex
	globalWfpUdpBlock *WfpUdpBlock
)

func rollbackUdpBlock(engine uintptr, filterKeys []windows.GUID, sublayerKey windows.GUID) {
	for _, key := range filterKeys {
		k := key
		fwpmFilterDeleteByKeyFn(engine, &k)
	}
	kSublayer := sublayerKey
	fwpmSubLayerDeleteByKeyFn(engine, &kSublayer)
	fwpmEngineCloseFn(engine)
}

var (
	wfpUdpExemptPortsV4 = []uint16{53, 67, 68}    // DNS, DHCPv4 server, DHCPv4 client
	wfpUdpExemptPortsV6 = []uint16{53, 546, 547}  // DNS, DHCPv6 client, DHCPv6 server
)

const (
	wfpUdpPermitWeight uint8 = 10
	wfpUdpBlockWeight  uint8 = 1
)

// ApplyUdpBlock adds a dynamic WFP sublayer and filters on BOTH
// FWPM_LAYER_ALE_AUTH_CONNECT_V4 and FWPM_LAYER_ALE_AUTH_CONNECT_V6 that:
//  1. Permit essential UDP protocols (DNS :53, DHCPv4 :67/:68, DHCPv6 :546/:547)
//     at a higher filter weight (FWP_UINT8=10) inside this sublayer, and
//  2. Block all other outbound UDP traffic (IPPROTO_UDP=17) at a lower weight
//     (FWP_UINT8=1) so VoIP apps fast-fail UDP and fall back to TURN-over-TCP.
//
// Using explicit higher-weight PERMIT filters avoids WFP's same-fieldKey OR
// evaluation quirk on multiple FWP_MATCH_NOT_EQUAL conditions and guarantees
// Windows DHCP renewals and reconnects are never blocked while Lux is active.
// The session is dynamic so Windows cleans it up automatically if the process exits.
func ApplyUdpBlock() error {
	udpBlockMu.Lock()
	defer udpBlockMu.Unlock()
	if globalWfpUdpBlock != nil {
		return nil
	}

	name, err := windows.UTF16PtrFromString("Lux Dynamic UDP Block")
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString(UDP block session name): %w", err)
	}
	desc, err := windows.UTF16PtrFromString("Blocks IPv4 and IPv6 UDP traffic (except DNS and DHCP) when upstream proxy lacks UDP support")
	if err != nil {
		return fmt.Errorf("UTF16PtrFromString(UDP block session desc): %w", err)
	}
	session := &fwpmSession0{
		displayData: fwpmDisplayData0{name: name, description: desc},
		flags:       fwpmSessionFlagDynamic,
	}
	engine, r := fwpmEngineOpenFn(session)
	runtime.KeepAlive(name)
	runtime.KeepAlive(desc)
	if r != 0 {
		return fmt.Errorf("FwpmEngineOpen0 failed for UDP block: 0x%08x", r)
	}

	sublayerKey := newGUIDFn()
	sublayerName, err := windows.UTF16PtrFromString("Lux UDP Block Sublayer")
	if err != nil {
		fwpmEngineCloseFn(engine)
		return fmt.Errorf("UTF16PtrFromString(UDP block sublayer name): %w", err)
	}
	sublayer := &fwpmSublayer0{
		sublayerKey: sublayerKey,
		displayData: fwpmDisplayData0{name: sublayerName},
		weight:      0x8000,
	}
	r = fwpmSubLayerAddFn(engine, sublayer)
	runtime.KeepAlive(sublayerName)
	if r != 0 {
		fwpmEngineCloseFn(engine)
		return fmt.Errorf("FwpmSubLayerAdd0 failed for UDP block: 0x%08x", r)
	}

	var filterKeys []windows.GUID
	var filterIDs []uint64
	for _, layer := range wfpAuthConnectLayers {
		exemptPorts := wfpUdpExemptPortsV4
		if layer.guid == fwpmLayerALEAuthConnectV6 {
			exemptPorts = wfpUdpExemptPortsV6
		}
		for _, port := range exemptPorts {
			permitKey := newGUIDFn()
			permitName, err := windows.UTF16PtrFromString(fmt.Sprintf("Lux UDP Block: Permit UDP/%d (%s)", port, layer.label))
			if err != nil {
				rollbackUdpBlock(engine, filterKeys, sublayerKey)
				return fmt.Errorf("UTF16PtrFromString(UDP permit filter name %s/%d): %w", layer.label, port, err)
			}
			permitConds := [2]fwpmFilterCondition0{
				{
					fieldKey:  fwpmConditionIPProtocol,
					matchType: fwpMatchEqual,
					conditionValue: fwpConditionValue0{
						valueType: fwpConditionValueTypeUInt8,
						value:     17, // IPPROTO_UDP
					},
				},
				{
					fieldKey:  fwpmConditionIPRemotePort,
					matchType: fwpMatchEqual,
					conditionValue: fwpConditionValue0{
						valueType: fwpConditionValueTypeUInt16,
						value:     uintptr(port),
					},
				},
			}
			permitFilter := &fwpmFilter0{
				filterKey:     permitKey,
				displayData:   fwpmDisplayData0{name: permitName},
				layerKey:      layer.guid,
				sublayerKey:   sublayerKey,
				weight:        fwpValue0{valueType: fwpConditionValueTypeUInt8, value: uintptr(wfpUdpPermitWeight)},
				numConditions: 2,
				conditions:    &permitConds[0],
				action:        fwpmAction0{actionType: fwpActionPermit},
			}
			filterId, r := fwpmFilterAddFn(engine, permitFilter)
			runtime.KeepAlive(permitName)
			runtime.KeepAlive(&permitConds)
			if r != 0 {
				rollbackUdpBlock(engine, filterKeys, sublayerKey)
				return fmt.Errorf("FwpmFilterAdd0 failed for UDP permit (%s/%d): 0x%08x", layer.label, port, r)
			}
			filterKeys = append(filterKeys, permitKey)
			filterIDs = append(filterIDs, filterId)
		}

		blockKey := newGUIDFn()
		blockName, err := windows.UTF16PtrFromString(fmt.Sprintf("Lux UDP Block: Drop non-DNS/DHCP UDP (%s)", layer.label))
		if err != nil {
			rollbackUdpBlock(engine, filterKeys, sublayerKey)
			return fmt.Errorf("UTF16PtrFromString(UDP block filter name %s): %w", layer.label, err)
		}
		blockConds := [1]fwpmFilterCondition0{
			{
				fieldKey:  fwpmConditionIPProtocol,
				matchType: fwpMatchEqual,
				conditionValue: fwpConditionValue0{
					valueType: fwpConditionValueTypeUInt8,
					value:     17, // IPPROTO_UDP
				},
			},
		}
		blockFilter := &fwpmFilter0{
			filterKey:     blockKey,
			displayData:   fwpmDisplayData0{name: blockName},
			layerKey:      layer.guid,
			sublayerKey:   sublayerKey,
			weight:        fwpValue0{valueType: fwpConditionValueTypeUInt8, value: uintptr(wfpUdpBlockWeight)},
			numConditions: 1,
			conditions:    &blockConds[0],
			action:        fwpmAction0{actionType: fwpActionBlock},
		}
		filterId, r := fwpmFilterAddFn(engine, blockFilter)
		runtime.KeepAlive(blockName)
		runtime.KeepAlive(&blockConds)
		if r != 0 {
			rollbackUdpBlock(engine, filterKeys, sublayerKey)
			return fmt.Errorf("FwpmFilterAdd0 failed for UDP block (%s): 0x%08x", layer.label, r)
		}
		filterKeys = append(filterKeys, blockKey)
		filterIDs = append(filterIDs, filterId)
	}

	globalWfpUdpBlock = &WfpUdpBlock{
		engine:      engine,
		sublayerKey: sublayerKey,
		filterKeys:  filterKeys,
	}
	log.Infoln(log.FormatLog(log.ExecutorPrefix, "WFP UDP block: activated v4+v6 (DNS+DHCP exempt, filterIds=%v)"), filterIDs)
	return nil
}

// CloseUdpBlock explicitly tears down the dynamic WFP UDP block filters (v4+v6), sublayer, and engine.
func CloseUdpBlock() {
	udpBlockMu.Lock()
	defer udpBlockMu.Unlock()
	if globalWfpUdpBlock == nil {
		return
	}

	for _, key := range globalWfpUdpBlock.filterKeys {
		k := key
		fwpmFilterDeleteByKeyFn(globalWfpUdpBlock.engine, &k)
	}

	kSublayer := globalWfpUdpBlock.sublayerKey
	fwpmSubLayerDeleteByKeyFn(globalWfpUdpBlock.engine, &kSublayer)

	fwpmEngineCloseFn(globalWfpUdpBlock.engine)
	globalWfpUdpBlock = nil
	log.Infoln("%s", log.FormatLog(log.ExecutorPrefix, "WFP UDP block: closed"))
}

// IsUdpBlockActive reports whether the dynamic WFP UDP block is currently applied.
func IsUdpBlockActive() bool {
	udpBlockMu.Lock()
	defer udpBlockMu.Unlock()
	return globalWfpUdpBlock != nil
}

func ApplyProcessBypasses() {
	rawConfig, err := configuration.Read()
	if err != nil {
		return
	}
	effective := configuration.EffectiveRulesFrom(rawConfig)
	entries := collectProcessBypasses(rawConfig, effective)

	wfpBypassMu.Lock()
	defer wfpBypassMu.Unlock()

	// Tear down any previous WFP bypass filters so repeated calls are idempotent
	// and deleting all bypass entries removes stale permits.
	closeWfpBypassLocked()
	if len(entries) == 0 {
		return
	}

	// Resolve process names to executable paths and deduplicate on (exePath, protocol),
	// dropping narrower protocol entries when an Any entry resolves to the same binary.
	type resolvedEntry struct {
		exePath  string
		protocol constants.RuleProtocol
	}
	var resolved []resolvedEntry
	hasAnyPath := make(map[string]bool)
	for _, entry := range entries {
		exePath := resolveProcessPath(entry.Process)
		if exePath == "" {
			log.Warnln(log.FormatLog(log.ExecutorPrefix, "WFP bypass: could not resolve path for %q"), entry.Process)
			continue
		}
		if entry.Protocol == constants.RuleProtocolAny {
			hasAnyPath[strings.ToLower(exePath)] = true
		}
		resolved = append(resolved, resolvedEntry{exePath: exePath, protocol: entry.Protocol})
	}
	if len(resolved) == 0 {
		return
	}
	if err := initWfpBypassLocked(); err != nil {
		log.Warnln(log.FormatLog(log.ExecutorPrefix, "WFP bypass init failed: %v"), err)
		return
	}
	type pathProtoKey struct {
		path  string
		proto constants.RuleProtocol
	}
	seen := make(map[pathProtoKey]bool)
	for _, item := range resolved {
		lowerPath := strings.ToLower(item.exePath)
		if item.protocol != constants.RuleProtocolAny && hasAnyPath[lowerPath] {
			continue
		}
		k := pathProtoKey{path: lowerPath, proto: item.protocol}
		if seen[k] {
			continue
		}
		seen[k] = true
		if err := addProcessBypassWithProtocolLocked(item.exePath, item.protocol); err != nil {
			log.Warnln(log.FormatLog(log.ExecutorPrefix, "WFP bypass: %v"), err)
		}
	}
}

func resolveProcessPath(name string) string {
	if filepath.IsAbs(name) {
		if _, err := os.Stat(name); err == nil {
			return name
		}
		return ""
	}
	if !strings.HasSuffix(strings.ToLower(name), ".exe") {
		name += ".exe"
	}
	paths := []string{
		filepath.Join(os.Getenv("ProgramFiles"), name),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), name),
		filepath.Join(os.Getenv("LOCALAPPDATA"), name),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", name),
	}
	for _, p := range paths {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}

	// 1. Check WindowsApps packages (e.g. C:\Program Files\WindowsApps\*\<name>)
	if p := findWindowsAppsPath(name); p != "" {
		return p
	}

	// 2. Inspect running processes via Toolhelp32 snapshot & QueryFullProcessImageNameW
	if p := findRunningProcessPath(name); p != "" {
		return p
	}

	return ""
}

func findWindowsAppsPath(name string) string {
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	if matches, err := filepath.Glob(filepath.Join(progFiles, "WindowsApps", "*", name)); err == nil {
		for _, m := range matches {
			if _, err := os.Stat(m); err == nil {
				return m
			}
		}
	}
	if matches, err := filepath.Glob(filepath.Join(progFiles, "WindowsApps", "*", "app", name)); err == nil {
		for _, m := range matches {
			if _, err := os.Stat(m); err == nil {
				return m
			}
		}
	}
	if progW64 := os.Getenv("ProgramW6432"); progW64 != "" && progW64 != progFiles {
		if matches, err := filepath.Glob(filepath.Join(progW64, "WindowsApps", "*", name)); err == nil {
			for _, m := range matches {
				if _, err := os.Stat(m); err == nil {
					return m
				}
			}
		}
	}
	return ""
}

func findRunningProcessPath(targetExe string) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return ""
	}

	for {
		exeName := windows.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(exeName, targetExe) {
			hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, entry.ProcessID)
			if err == nil {
				var buf [4096]uint16
				size := uint32(len(buf))
				r, _, _ := procQueryFullProcessImageNameW.Call(
					uintptr(hProc),
					0,
					uintptr(unsafe.Pointer(&buf[0])),
					uintptr(unsafe.Pointer(&size)),
				)
				windows.CloseHandle(hProc)
				if r != 0 && size > 0 {
					p := windows.UTF16ToString(buf[:size])
					if _, err := os.Stat(p); err == nil {
						return p
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return ""
}

func getWfpAppID(path string) (*fwpByteBlob, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var blob *fwpByteBlob
	r, _, _ := procFwpmGetAppIdFromFileName0.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&blob)))
	if r != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0 failed: 0x%08x", r)
	}
	return blob, nil
}

func freeWfpAppID(blob *fwpByteBlob) {
	if blob != nil {
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob)))
	}
}

func newGUID() windows.GUID {
	var guid windows.GUID
	procCoCreateGuid.Call(uintptr(unsafe.Pointer(&guid)))
	return guid
}
