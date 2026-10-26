package control

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuntimeMetadataRequiresAuthenticatedScope(t *testing.T) {
	store := testStore(t)
	secret, err := store.CreateIdentity("observer", "auditor", 3600)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Store: store, Gateway: &Gateway{}}
	call := func(credential string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/v1/runtime", nil)
		if credential != "" {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, r)
		return w
	}
	if w := call(""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := call(secret); w.Code != 200 || !strings.Contains(w.Body.String(), `"version":1`) {
		t.Fatal(w.Code, w.Body.String())
	}
	partition, err := NewPartitionRuntime(store, "alpha", "/run/gateway", "/module", []string{"app"})
	if err != nil {
		t.Fatal(err)
	}
	server.Gateway.Partition = partition
	if w := call(secret); w.Code != 403 {
		t.Fatal("metadata bypassed membership", w.Code)
	}
	if _, err = partition.SetMember("observer", 3600); err != nil {
		t.Fatal(err)
	}
	response := call(secret)
	var report map[string]any
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &report) != nil {
		t.Fatal(response.Code)
	}
	for key := range report {
		if strings.Contains(key, "command") || strings.Contains(key, "environment") || strings.Contains(key, "credential") {
			t.Fatal("private process metadata exposed", key)
		}
	}
}
