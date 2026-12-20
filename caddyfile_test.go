package accessguard

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/iNem0o/huisclos/internal/state"
)

func TestCaddyfileStrictConfiguration(t *testing.T) {
	tests := []struct {
		name  string
		input string
		paths []string
		bad   bool
	}{
		{"deny all", "access_guard", nil, false},
		{"public paths", "access_guard {\n public_paths /public /healthz\n}", []string{"/public", "/healthz"}, false},
		{"inline argument", "access_guard allow", nil, true},
		{"missing paths", "access_guard {\n public_paths\n}", nil, true},
		{"unknown option", "access_guard {\n allow_all true\n}", nil, true},
		{"repeated option", "access_guard {\n public_paths /public\n public_paths /admin\n}", nil, true},
		{"wildcard", "access_guard {\n public_paths /*\n}", nil, true},
		{"duplicate path", "access_guard {\n public_paths /public /public\n}", nil, true},
		{"nested block", "access_guard {\n public_paths /public {\n ignored true\n }\n}", nil, true},
		{"permission", "access_guard {\n permission demo read /documents\n}", nil, false},
		{"permission arity", "access_guard {\n permission demo read\n}", nil, true},
		{"permission wildcard", "access_guard {\n permission demo read /docs/*\n}", nil, true},
		{"permission control plane", "access_guard {\n permission control.admin read /\n}", nil, true},
		{"permission repeated", "access_guard {\n permission demo read /a\n permission demo read /b\n}", nil, true},
		{"accept tokens", "access_guard {\n permission demo read /a\n accept_tokens\n}", nil, false},
		{"accept tokens without permission", "access_guard {\n accept_tokens\n}", nil, true},
		{"accept tokens argument", "access_guard {\n permission demo read /a\n accept_tokens yes\n}", nil, true},
		{"accept client certs", "access_guard {\n permission demo read /a\n accept_client_certs\n}", nil, false},
		{"accept client certs without permission", "access_guard {\n accept_client_certs\n}", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m Middleware
			err := m.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if (err != nil) != tt.bad {
				t.Fatalf("error=%v; want bad=%v", err, tt.bad)
			}
			if !tt.bad && !reflect.DeepEqual(m.PublicPaths, tt.paths) {
				t.Errorf("got paths %v, want %v", m.PublicPaths, tt.paths)
			}
			if tt.name == "permission" && (m.Permission == nil || *m.Permission != (state.Permission{Service: "demo", Action: "read", Resource: "/documents"})) {
				t.Errorf("permission not parsed: %+v", m.Permission)
			}
		})
	}
}

func TestAdapterRetainsExplicitHandlerOrder(t *testing.T) {
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	encoded, _, err := adapter.Adapt([]byte("{\n admin off\n}\nhttp://127.0.0.1:18080 {\n route {\n access_guard {\n public_paths /public\n }\n respond 204\n }\n}\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	var orderedHandlers []string
	var walk func(any)
	walk = func(value any) {
		switch node := value.(type) {
		case map[string]any:
			if handler, ok := node["handler"].(string); ok {
				orderedHandlers = append(orderedHandlers, handler)
			}
			// Only recurse into ordered route/handler containers. Map iteration
			// must not accidentally manufacture an apparent execution order.
			for _, key := range []string{"apps", "http", "servers", "srv0", "routes", "handle"} {
				if child, ok := node[key]; ok {
					walk(child)
				}
			}
		case []any:
			for _, child := range node {
				walk(child)
			}
		}
	}
	walk(document)
	var guard, responder = -1, -1
	for index, handler := range orderedHandlers {
		switch handler {
		case "access_guard":
			guard = index
		case "static_response":
			responder = index
		}
	}
	if guard < 0 || responder <= guard {
		t.Fatalf("guard is not before responder: %v; JSON=%s", orderedHandlers, encoded)
	}
}
