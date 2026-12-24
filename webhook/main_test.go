package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// scanAPI answers like the real one for a few fixed scan ids.
func scanAPI(t *testing.T) *httptest.Server {
	replies := map[string]string{
		"/scan/a1": `{"status":"passed","verdict":"PASS","summary":"nothing found"}`,
		"/scan/a2": `{"status":"passed","verdict":"WARN","summary":"holds more than plain weights"}`,
		"/scan/a3": `{"status":"failed","verdict":"FAIL","summary":"called malicious by picklescan"}`,
		"/scan/a4": `{"status":"error","verdict":"INCOMPLETE","summary":"the file was not scanned"}`,
		"/scan/a5": `{"status":"scanning","verdict":null,"summary":null}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/scan/a6" {
			w.WriteHeader(http.StatusInternalServerError)
		} else if body, ok := replies[r.URL.Path]; ok {
			fmt.Fprint(w, body)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func review(t *testing.T, wh *webhook, annotations string) *admissionResponse {
	t.Helper()
	body := fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
		"uid":"u1","kind":{"kind":"Pod"},"namespace":"prod","operation":"CREATE",
		"object":{"metadata":{"name":"model","annotations":%s}}}}`, annotations)
	rec := httptest.NewRecorder()
	wh.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(body)))
	var out admissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Response == nil {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body)
	}
	if out.Response.UID != "u1" {
		t.Errorf("uid %q, want u1", out.Response.UID)
	}
	return out.Response
}

func TestDecisions(t *testing.T) {
	wh := &webhook{api: scanAPI(t).URL, client: http.DefaultClient}
	cases := []struct {
		name, annotations string
		allowed           bool
		says              string
	}{
		{"no annotation", `{}`, true, ""},
		{"passed", `{"modelguard.io/scan-id":"a1"}`, true, ""},
		{"warning", `{"modelguard.io/scan-id":"a2"}`, true, "holds more than plain weights"},
		{"failed", `{"modelguard.io/scan-id":"a3"}`, false, "called malicious by picklescan"},
		{"incomplete", `{"modelguard.io/scan-id":"a4"}`, false, "INCOMPLETE"},
		{"still running", `{"modelguard.io/scan-id":"a5"}`, false, "still scanning"},
		{"api broken", `{"modelguard.io/scan-id":"a6"}`, false, "could not check"},
		{"unknown scan", `{"modelguard.io/scan-id":"ff"}`, false, "does not exist"},
		{"empty id", `{"modelguard.io/scan-id":""}`, false, "not a scan id"},
		{"path in id", `{"modelguard.io/scan-id":"../health"}`, false, "not a scan id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := review(t, wh, c.annotations)
			if resp.Allowed != c.allowed {
				t.Errorf("allowed = %t, want %t", resp.Allowed, c.allowed)
			}
			said := strings.Join(resp.Warnings, " ")
			if resp.Status != nil {
				said += resp.Status.Message
			}
			if !strings.Contains(said, c.says) {
				t.Errorf("said %q, want %q in it", said, c.says)
			}
		})
	}
}

func TestAPIDown(t *testing.T) {
	srv := scanAPI(t)
	srv.Close()
	for _, open := range []bool{false, true} {
		wh := &webhook{api: srv.URL, client: http.DefaultClient, failOpen: open}
		if resp := review(t, wh, `{"modelguard.io/scan-id":"a1"}`); resp.Allowed != open {
			t.Errorf("failOpen=%t: allowed = %t", open, resp.Allowed)
		}
	}
}

func TestBadBody(t *testing.T) {
	rec := httptest.NewRecorder()
	(&webhook{}).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader("{}")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400", rec.Code)
	}
}
