package main

import (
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
		"/scan/a1": `{"status":"passed","verdict":"PASS","summary":"nothing found","sha256":"abc123"}`,
		"/scan/a2": `{"status":"passed","verdict":"WARN","summary":"holds more than plain weights","sha256":"abc123"}`,
		"/scan/a3": `{"status":"failed","verdict":"FAIL","summary":"called malicious by picklescan"}`,
		"/scan/a4": `{"status":"error","verdict":"INCOMPLETE","summary":"the file was not scanned"}`,
		"/scan/a5": `{"status":"scanning","verdict":null,"summary":null,"sha256":"abc123"}`,
		"/scan/a7": `{"status":"passed","verdict":"PASS","summary":"nothing found"}`,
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

func send(t *testing.T, wh *webhook, url, object string) *admissionResponse {
	t.Helper()
	body := fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
		"uid":"u1","kind":{"kind":"Pod"},"namespace":"prod","operation":"CREATE","object":%s}}`, object)
	rec := httptest.NewRecorder()
	wh.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, url, strings.NewReader(body)))
	var out admissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Response == nil {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body)
	}
	if out.Response.UID != "u1" {
		t.Errorf("uid %q, want u1", out.Response.UID)
	}
	return out.Response
}

func named(id string) string {
	return fmt.Sprintf(`{"modelguard.io/scan-id":%q,"modelguard.io/model-path":"/models/m.pt"}`, id)
}

func with(annotations, more string) string {
	return strings.TrimSuffix(annotations, "}") + "," + more + "}"
}

func podWith(annotations string) string {
	return fmt.Sprintf(`{"metadata":{"name":"model","annotations":%s},"spec":{"containers":[{"name":"app","image":"app:1"}]}}`, annotations)
}

func TestDecisions(t *testing.T) {
	wh := &webhook{api: scanAPI(t).URL, client: http.DefaultClient}
	cases := []struct {
		name, annotations string
		allowed           bool
		says              string
	}{
		{"no annotation", `{}`, true, ""},
		{"passed", named("a1"), true, ""},
		{"warning", named("a2"), false, "holds more than plain weights, set modelguard.io/allow-warnings"},
		{"warning allowed", with(named("a2"), `"modelguard.io/allow-warnings":"true"`), true, "holds more than plain weights"},
		{"failed but warnings allowed", with(named("a3"), `"modelguard.io/allow-warnings":"true"`), false, "FAIL"},
		{"failed", named("a3"), false, "called malicious by picklescan"},
		{"incomplete", named("a4"), false, "INCOMPLETE"},
		{"still running", named("a5"), false, "still scanning"},
		{"api broken", named("a6"), false, "could not check"},
		{"unknown scan", named("ff"), false, "does not exist"},
		{"empty id", named(""), false, "scan-id is missing"},
		{"path in id", named("../health"), false, "not a scan id"},
		{"scan but no file", `{"modelguard.io/scan-id":"a1"}`, false, "which file"},
		{"file but no scan", `{"modelguard.io/model-path":"/m.pt"}`, false, "scan-id is missing"},
		{"typo", `{"modelguard.io/scanid":"a1"}`, false, "scan-id is missing"},
		{"someone else's annotation", `{"example.com/modelguard.io":"a1"}`, true, ""},
		{"scan without a hash", named("a7"), false, "no hash"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := send(t, wh, "/mutate", podWith(c.annotations))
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
		if resp := send(t, wh, "/mutate", podWith(named("a1"))); resp.Allowed != open {
			t.Errorf("failOpen=%t: allowed = %t", open, resp.Allowed)
		}
	}
}

func TestBadBody(t *testing.T) {
	rec := httptest.NewRecorder()
	(&webhook{}).routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", strings.NewReader("{}")))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status %d, want 400", rec.Code)
	}
}
