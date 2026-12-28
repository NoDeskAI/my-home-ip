package daemon

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"my-home-ip/internal/model"
)

func TestHandleSeriesRejectsDuplicateTemplateAndApp(t *testing.T) {
	store, err := model.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(cfg *model.AppConfig) error {
		cfg.Enabled = false
		cfg.Proxies = []model.ResidentialProxy{
			{ID: "res_1", Name: "US", Protocol: "socks5", Server: "198.51.100.10", Port: 1080},
		}
		cfg.Series = []model.Series{
			{
				ID:      "ser_g1",
				Name:    "Google / Gemini 系列",
				ProxyID: "res_1",
				Enabled: true,
				Apps: []model.SeriesApp{
					{AppName: "Antigravity", AppPath: "/Applications/Antigravity.app"},
				},
				Domains: []string{"google.com", "googleapis.com"},
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, "", t.TempDir())

	postSeries := func(payload map[string]any) *httptest.ResponseRecorder {
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/api/series", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		srv.handleSeries(rec, req)
		return rec
	}

	// 1. Reject duplicate Google preset template ("Google / Gemini 模板")
	rec := postSeries(map[string]any{
		"name":     "Google / Gemini 模板",
		"proxy_id": "res_1",
		"enabled":  true,
		"domains":  []string{"google.com", "googleapis.com"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "同名或同系模板") {
		t.Fatalf("expected 400 canonical name conflict, got code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Reject binding Antigravity to another template
	rec = postSeries(map[string]any{
		"name":     "Custom Workspace",
		"proxy_id": "res_1",
		"enabled":  true,
		"apps": []map[string]string{
			{"app_name": "Antigravity", "app_path": "/Applications/Antigravity.app"},
		},
		"domains": []string{"workspace-custom.dev"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "已关联在模板") {
		t.Fatalf("expected 400 app conflict, got code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Reject duplicate domain subset under a different name
	rec = postSeries(map[string]any{
		"name":     "Another Google",
		"proxy_id": "res_1",
		"enabled":  true,
		"domains":  []string{"google.com"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "包含在模板") {
		t.Fatalf("expected 400 domain subset conflict, got code=%d body=%s", rec.Code, rec.Body.String())
	}

	if got := len(store.Snapshot().Series); got != 1 {
		t.Fatalf("expected Series count to remain 1 after rejected requests, got %d", got)
	}
}
