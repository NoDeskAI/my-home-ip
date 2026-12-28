package model

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalSeriesIdentityName(t *testing.T) {
	cases := []struct {
		a, b string
		same bool
	}{
		{"Google / Gemini 系列", "Google / Gemini 模板", true},
		{"  google / gemini   模板 ", "Google / Gemini", true},
		{"OpenAI / ChatGPT 系列", "OpenAI / ChatGPT 模板", true},
		{"Shopify 系列", "Shopify 模板", true},
		{"Google / Gemini 模板", "OpenAI / ChatGPT 模板", false},
		{"系列", "模板", false},
	}
	for _, tc := range cases {
		ca := CanonicalSeriesIdentityName(tc.a)
		cb := CanonicalSeriesIdentityName(tc.b)
		if (ca == cb) != tc.same {
			t.Fatalf("CanonicalSeriesIdentityName(%q)=%q vs (%q)=%q, want same=%v", tc.a, ca, tc.b, cb, tc.same)
		}
	}
}

func TestValidateSeriesConflict(t *testing.T) {
	existing := []Series{
		{
			ID:      "ser_google",
			Name:    "Google / Gemini 系列",
			ProxyID: "res_1",
			Enabled: true,
			Apps: []SeriesApp{
				{AppName: "Antigravity", AppPath: `C:\Users\Admin\AppData\Local\Programs\Antigravity\Antigravity.exe`},
			},
			Domains: []string{
				"google.com",
				"googleapis.com",
				"gstatic.com",
				"gemini.google.com",
				"recaptcha.net",
			},
		},
		{
			ID:      "ser_openai",
			Name:    "OpenAI / ChatGPT 模板",
			ProxyID: "res_1",
			Enabled: true,
			Apps: []SeriesApp{
				{AppName: "ChatGPT", AppPath: `C:\Program Files\ChatGPT\ChatGPT.exe`},
			},
			Domains: []string{
				"openai.com",
				"chatgpt.com",
				"challenges.cloudflare.com",
				"arkoselabs.com",
			},
		},
	}

	// 1. Duplicate canonical name ("系列" vs "模板") must be rejected
	err := ValidateSeriesConflict(existing, Series{
		Name:    "Google / Gemini 模板",
		ProxyID: "res_1",
		Enabled: true,
		Domains: []string{"example.org"},
	})
	if err == nil || !strings.Contains(err.Error(), "同名或同系模板") {
		t.Fatalf("expected canonical name conflict error, got %v", err)
	}

	// 2. Duplicate pinned application (case-insensitive Windows path) must be rejected
	err = ValidateSeriesConflict(existing, Series{
		Name:    "自定义 AI 开发",
		ProxyID: "res_1",
		Enabled: true,
		Apps: []SeriesApp{
			{AppName: "Antigravity", AppPath: `c:/users/admin/appdata/local/programs/antigravity/antigravity.exe`},
		},
		Domains: []string{"custom-dev.io"},
	})
	if err == nil || !strings.Contains(err.Error(), "已关联在模板") {
		t.Fatalf("expected exclusive app conflict error, got %v", err)
	}

	// 3. Domain set already included in an existing template must be rejected even under a custom name
	err = ValidateSeriesConflict(existing, Series{
		Name:    "第二套谷歌",
		ProxyID: "res_2",
		Enabled: true,
		Domains: []string{"google.com", "googleapis.com"},
	})
	if err == nil || !strings.Contains(err.Error(), "包含在模板") {
		t.Fatalf("expected subset domain conflict error, got %v", err)
	}

	// 4. Subdomain completely shadowed by preceding enabled template's suffix rule must be rejected
	err = ValidateSeriesConflict(existing, Series{
		Name:    "Google Docs 专线",
		ProxyID: "res_2",
		Enabled: true,
		Domains: []string{"docs.google.com", "full:drive.google.com"},
	})
	if err == nil || !strings.Contains(err.Error(), "完全覆盖") {
		t.Fatalf("expected shadowed domain conflict error, got %v", err)
	}

	// 5. Distinct presets sharing auxiliary captcha/payment domains (e.g. Claude + Shopify sharing cloudflare/recaptcha/arkoselabs) MUST succeed
	err = ValidateSeriesConflict(existing, Series{
		Name:    "Anthropic / Claude 模板",
		ProxyID: "res_1",
		Enabled: true,
		Apps: []SeriesApp{
			{AppName: "Claude", AppPath: `C:\Program Files\Claude\Claude.exe`},
		},
		Domains: []string{
			"claude.ai",
			"anthropic.com",
			"challenges.cloudflare.com",
			"stripe.com",
		},
	})
	if err != nil {
		t.Fatalf("expected Claude preset with shared auxiliary domains to succeed, got %v", err)
	}

	// 6. Editing an existing template in place (including renaming "系列" -> "模板") MUST succeed
	err = ValidateSeriesConflict(existing, Series{
		ID:      "ser_google",
		Name:    "Google / Gemini 模板",
		ProxyID: "res_2",
		Enabled: true,
		Apps:    existing[0].Apps,
		Domains: append(existing[0].Domains, "youtube.com"),
	})
	if err != nil {
		t.Fatalf("expected in-place edit of ser_google to succeed, got %v", err)
	}
}

func TestDeduplicateRedundantSeriesOnLoad(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{
  "enabled": true,
  "proxies": [
    {"id": "res_1", "name": "US-LA", "protocol": "socks5", "server": "205.179.215.38", "port": 7129}
  ],
  "series": [
    {
      "id": "ser_old",
      "name": "Google / Gemini 系列",
      "proxy_id": "res_1",
      "fail_mode": "strict",
      "enabled": true,
      "apps": [{"app_name": "Antigravity", "app_path": "C:\\Program Files\\Antigravity\\Antigravity.exe"}],
      "domains": ["google.com", "googleapis.com"]
    },
    {
      "id": "ser_dup",
      "name": "Google / Gemini 模板",
      "proxy_id": "res_1",
      "fail_mode": "strict",
      "enabled": true,
      "apps": [{"app_name": "Antigravity", "app_path": "C:\\Program Files\\Antigravity\\Antigravity.exe"}],
      "domains": ["google.com", "googleapis.com", "gemini.google.com"]
    }
  ]
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}
	snap := store.Snapshot()
	if len(snap.Series) != 1 {
		t.Fatalf("expected duplicate clone template to be merged into 1 series, got %d: %+v", len(snap.Series), snap.Series)
	}
	if snap.Series[0].ID != "ser_old" {
		t.Fatalf("expected earliest template ID ser_old to be preserved, got %q", snap.Series[0].ID)
	}
	if len(snap.Series[0].Apps) != 1 {
		t.Fatalf("expected deduplicated apps len=1, got %+v", snap.Series[0].Apps)
	}
	if len(snap.Series[0].Domains) != 3 {
		t.Fatalf("expected merged domains len=3, got %+v", snap.Series[0].Domains)
	}
}
