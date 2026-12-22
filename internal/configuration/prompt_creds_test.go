package configuration

import (
	"encoding/json"
	"testing"
)

func TestShouldSuppressAutoStartForCredsPrompt(t *testing.T) {
	cases := []struct {
		mode string
		want bool
	}{
		{"", false},
		{"off", false},
		{"login", true},
		{"always", true},
		{"LOGIN", true},
		{"  Always  ", true},
		{"never", false},
		{"logout", false},
	}
	for _, c := range cases {
		if got := ShouldSuppressAutoStartForCredsPrompt(c.mode); got != c.want {
			t.Errorf("ShouldSuppressAutoStartForCredsPrompt(%q) = %v, want %v", c.mode, got, c.want)
		}
	}
}

func TestSettingCfgPromptCredsOnLoginRoundTrip(t *testing.T) {
	in := SettingCfg{
		Mode:               "tun",
		PromptCredsOnLogin: "login",
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal to map: %v", err)
	}
	if raw["promptCredsOnLogin"] != "login" {
		t.Errorf("json key promptCredsOnLogin = %v, want \"login\"", raw["promptCredsOnLogin"])
	}

	var out SettingCfg
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal to struct: %v", err)
	}
	if out.PromptCredsOnLogin != "login" {
		t.Errorf("round-trip PromptCredsOnLogin = %q, want \"login\"", out.PromptCredsOnLogin)
	}
}

func TestSettingCfgPromptCredsOnLoginOmitEmpty(t *testing.T) {
	data, err := json.Marshal(SettingCfg{Mode: "tun"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal to map: %v", err)
	}
	if _, ok := raw["promptCredsOnLogin"]; ok {
		t.Errorf("empty PromptCredsOnLogin must be omitted, got key in %v", raw)
	}
}
