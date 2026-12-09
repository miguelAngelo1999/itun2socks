//go:build windows

package executor

import (
	"testing"
	"unsafe"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

type recordedWfpFilter struct {
	filterKey     windows.GUID
	layerKey      windows.GUID
	sublayerKey   windows.GUID
	flags         uint32
	weight        fwpValue0
	actionType    uint32
	conditions    []fwpmFilterCondition0
	displayName   string
}

type mockWfpEnv struct {
	nextEngine      uintptr
	nextGUIDSeq     uint32
	nextFilterID    uint64
	openedEngines   []uintptr
	closedEngines   []uintptr
	addedSublayers  []fwpmSublayer0
	deletedSublayer []windows.GUID
	addedFilters    []recordedWfpFilter
	deletedFilters  []windows.GUID
	failFilterAt    int // 1-based call index to fail FwpmFilterAdd0 (0 = never)
	filterAddCalls  int
}

func installMockWfp(t *testing.T) *mockWfpEnv {
	t.Helper()
	env := &mockWfpEnv{
		nextEngine:   0x100,
		nextFilterID: 1000,
	}

	origOpen := fwpmEngineOpenFn
	origClose := fwpmEngineCloseFn
	origSubAdd := fwpmSubLayerAddFn
	origSubDel := fwpmSubLayerDeleteByKeyFn
	origFiltAdd := fwpmFilterAddFn
	origFiltDel := fwpmFilterDeleteByKeyFn
	origAppID := getWfpAppIDFn
	origFreeAppID := freeWfpAppIDFn
	origNewGUID := newGUIDFn

	t.Cleanup(func() {
		CloseUdpBlock()
		CloseWfpBypass()
		fwpmEngineOpenFn = origOpen
		fwpmEngineCloseFn = origClose
		fwpmSubLayerAddFn = origSubAdd
		fwpmSubLayerDeleteByKeyFn = origSubDel
		fwpmFilterAddFn = origFiltAdd
		fwpmFilterDeleteByKeyFn = origFiltDel
		getWfpAppIDFn = origAppID
		freeWfpAppIDFn = origFreeAppID
		newGUIDFn = origNewGUID
	})

	fwpmEngineOpenFn = func(_ *fwpmSession0) (uintptr, uintptr) {
		eng := env.nextEngine
		env.nextEngine++
		env.openedEngines = append(env.openedEngines, eng)
		return eng, 0
	}
	fwpmEngineCloseFn = func(engine uintptr) {
		env.closedEngines = append(env.closedEngines, engine)
	}
	fwpmSubLayerAddFn = func(_ uintptr, sublayer *fwpmSublayer0) uintptr {
		env.addedSublayers = append(env.addedSublayers, *sublayer)
		return 0
	}
	fwpmSubLayerDeleteByKeyFn = func(_ uintptr, key *windows.GUID) {
		env.deletedSublayer = append(env.deletedSublayer, *key)
	}
	fwpmFilterAddFn = func(_ uintptr, filter *fwpmFilter0) (uint64, uintptr) {
		env.filterAddCalls++
		if env.failFilterAt > 0 && env.filterAddCalls == env.failFilterAt {
			return 0, 0x80320001
		}
		var conds []fwpmFilterCondition0
		if filter.numConditions > 0 && filter.conditions != nil {
			raw := unsafe.Slice(filter.conditions, filter.numConditions)
			conds = append(conds, raw...)
		}
		name := ""
		if filter.displayData.name != nil {
			name = windows.UTF16PtrToString(filter.displayData.name)
		}
		env.addedFilters = append(env.addedFilters, recordedWfpFilter{
			filterKey:   filter.filterKey,
			layerKey:    filter.layerKey,
			sublayerKey: filter.sublayerKey,
			flags:       filter.flags,
			weight:      filter.weight,
			actionType:  filter.action.actionType,
			conditions:  conds,
			displayName: name,
		})
		env.nextFilterID++
		return env.nextFilterID, 0
	}
	fwpmFilterDeleteByKeyFn = func(_ uintptr, key *windows.GUID) {
		env.deletedFilters = append(env.deletedFilters, *key)
	}
	getWfpAppIDFn = func(_ string) (*fwpByteBlob, error) {
		dummy := byte(1)
		return &fwpByteBlob{size: 1, data: &dummy}, nil
	}
	freeWfpAppIDFn = func(_ *fwpByteBlob) {}
	newGUIDFn = func() windows.GUID {
		env.nextGUIDSeq++
		return windows.GUID{Data1: env.nextGUIDSeq}
	}

	return env
}

func TestWfpLayerV6GUID(t *testing.T) {
	expectedV6 := windows.GUID{
		Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	assert.Equal(t, expectedV6, fwpmLayerALEAuthConnectV6)
	assert.NotEqual(t, fwpmLayerALEAuthConnectV4, fwpmLayerALEAuthConnectV6)
}

func TestApplyAndCloseUdpBlock_V4AndV6(t *testing.T) {
	env := installMockWfp(t)

	require.NoError(t, ApplyUdpBlock())
	assert.True(t, IsUdpBlockActive())
	require.Len(t, env.addedSublayers, 1)
	assert.Equal(t, uint16(0x8000), env.addedSublayers[0].weight)
	// v4: 3 permits (DNS 53, DHCP 67, 68) + 1 block = 4
	// v6: 3 permits (DNS 53, DHCPv6 546, 547) + 1 block = 4
	require.Len(t, env.addedFilters, 8, "ApplyUdpBlock must install DNS+DHCP permits and UDP block on both IPv4 and IPv6")

	var v4PermitPorts, v6PermitPorts []uintptr
	v4Blocks, v6Blocks := 0, 0
	var allKeys []windows.GUID

	for _, f := range env.addedFilters {
		allKeys = append(allKeys, f.filterKey)
		assert.Equal(t, env.addedSublayers[0].sublayerKey, f.sublayerKey)
		assert.Equal(t, uint32(fwpConditionValueTypeUInt8), f.weight.valueType)

		if f.actionType == fwpActionPermit {
			assert.Equal(t, uintptr(wfpUdpPermitWeight), f.weight.value, "exempt permit filters must outrank block filter")
			assert.Equal(t, uint32(0), f.flags, "permit filters inside UDP block sublayer should not clear action right")
			require.Len(t, f.conditions, 2)
			assert.Equal(t, fwpmConditionIPProtocol, f.conditions[0].fieldKey)
			assert.Equal(t, uint32(fwpMatchEqual), f.conditions[0].matchType)
			assert.Equal(t, uintptr(17), f.conditions[0].conditionValue.value)
			assert.Equal(t, fwpmConditionIPRemotePort, f.conditions[1].fieldKey)
			assert.Equal(t, uint32(fwpMatchEqual), f.conditions[1].matchType)
			if f.layerKey == fwpmLayerALEAuthConnectV4 {
				v4PermitPorts = append(v4PermitPorts, f.conditions[1].conditionValue.value)
			} else if f.layerKey == fwpmLayerALEAuthConnectV6 {
				v6PermitPorts = append(v6PermitPorts, f.conditions[1].conditionValue.value)
			}
		} else {
			assert.Equal(t, uint32(fwpActionBlock), f.actionType)
			assert.Equal(t, uintptr(wfpUdpBlockWeight), f.weight.value)
			require.Len(t, f.conditions, 1)
			assert.Equal(t, fwpmConditionIPProtocol, f.conditions[0].fieldKey)
			assert.Equal(t, uint32(fwpMatchEqual), f.conditions[0].matchType)
			assert.Equal(t, uintptr(17), f.conditions[0].conditionValue.value)
			if f.layerKey == fwpmLayerALEAuthConnectV4 {
				v4Blocks++
			} else if f.layerKey == fwpmLayerALEAuthConnectV6 {
				v6Blocks++
			}
		}
	}

	assert.ElementsMatch(t, []uintptr{53, 67, 68}, v4PermitPorts, "IPv4 must exempt DNS (53) and DHCPv4 (67, 68)")
	assert.ElementsMatch(t, []uintptr{53, 546, 547}, v6PermitPorts, "IPv6 must exempt DNS (53) and DHCPv6 (546, 547)")
	assert.Equal(t, 1, v4Blocks)
	assert.Equal(t, 1, v6Blocks)

	// Idempotent second call should not add duplicate filters.
	require.NoError(t, ApplyUdpBlock())
	assert.Len(t, env.addedFilters, 8)

	// CloseUdpBlock must delete ALL filter keys, sublayer, and close engine.
	CloseUdpBlock()
	assert.False(t, IsUdpBlockActive())
	assert.ElementsMatch(t, allKeys, env.deletedFilters)
	assert.Equal(t, []windows.GUID{env.addedSublayers[0].sublayerKey}, env.deletedSublayer)
	assert.Equal(t, env.openedEngines, env.closedEngines)
}

func TestApplyUdpBlock_RollsBackV4WhenV6Fails(t *testing.T) {
	env := installMockWfp(t)
	env.failFilterAt = 5 // All 4 V4 filters succeed, first V6 permit fails

	err := ApplyUdpBlock()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "v6")
	assert.False(t, IsUdpBlockActive())
	require.Len(t, env.addedFilters, 4)
	expectedDeleted := make([]windows.GUID, 0, 4)
	for _, f := range env.addedFilters {
		expectedDeleted = append(expectedDeleted, f.filterKey)
	}
	assert.ElementsMatch(t, expectedDeleted, env.deletedFilters)
	assert.Equal(t, []windows.GUID{env.addedSublayers[0].sublayerKey}, env.deletedSublayer)
	assert.Equal(t, env.openedEngines, env.closedEngines)
}

func TestAddProcessBypassWithProtocol_AddsAndCleansUpV4AndV6(t *testing.T) {
	env := installMockWfp(t)

	require.NoError(t, InitWfpBypass())
	require.NoError(t, AddProcessBypassWithProtocol(`C:\Program Files\App\app.exe`, constants.RuleProtocolUDP))

	require.Len(t, env.addedFilters, 2, "process bypass must install both IPv4 and IPv6 permit filters")
	layers := []windows.GUID{env.addedFilters[0].layerKey, env.addedFilters[1].layerKey}
	assert.Contains(t, layers, fwpmLayerALEAuthConnectV4)
	assert.Contains(t, layers, fwpmLayerALEAuthConnectV6)

	for _, f := range env.addedFilters {
		assert.Equal(t, uint32(fwpActionPermit), f.actionType)
		assert.Equal(t, uint32(fwpmFilterFlagClearActionRight), f.flags)
		require.Len(t, f.conditions, 2)
		assert.Equal(t, fwpmConditionALEAppID, f.conditions[0].fieldKey)
		assert.Equal(t, fwpmConditionIPProtocol, f.conditions[1].fieldKey)
		assert.Equal(t, uintptr(17), f.conditions[1].conditionValue.value)
	}

	CloseWfpBypass()
	assert.ElementsMatch(t, []windows.GUID{
		env.addedFilters[0].filterKey,
		env.addedFilters[1].filterKey,
	}, env.deletedFilters)
}

func TestAddProcessBypassWithProtocol_RollsBackV4WhenV6Fails(t *testing.T) {
	env := installMockWfp(t)
	env.failFilterAt = 2 // V4 permit succeeds, V6 permit fails

	require.NoError(t, InitWfpBypass())
	err := AddProcessBypassWithProtocol(`C:\Windows\System32\cmd.exe`, constants.RuleProtocolAny)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "v6")
	require.Len(t, env.addedFilters, 1)
	assert.Equal(t, []windows.GUID{env.addedFilters[0].filterKey}, env.deletedFilters)
	assert.Empty(t, globalWfpBypass.filterKeys)
}
