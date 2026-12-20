package admin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONRejectsNestedAmbiguityAndInvalidEncoding(t *testing.T) {
	inputs := []string{
		`{"permissions":[{"service":"reports","service":"other","action":"GET","resource":"/"}]}`,
		`{"permissions":[{"service":"reports","Action":"GET","resource":"/"}]}`,
		`{"permissions":[{"service":"reports","action":"GET","resource":"/","\u0072esource":"/other"}]}`,
		"{\"permissions\":[],\"bad\":\"\xff\"}",
	}
	for _, input := range inputs {
		var target permissionsInput
		if err := decodeObject([]byte(input), &target); err == nil {
			t.Fatalf("ambiguous JSON was accepted: %q", input)
		}
	}
	var target permissionsInput
	if err := decodeObject([]byte(`{"permissions":[{"service":"reports","action":"GET","resource":"/"}]}`),
		&target); err != nil || target.Permissions == nil || len(*target.Permissions) != 1 {
		t.Fatalf("valid canonical JSON was rejected: %v", err)
	}
	deep := `{"value":` + strings.Repeat("[", 34) + "0" + strings.Repeat("]", 34) + "}"
	if err := decodeObject([]byte(deep), &target); err == nil || !strings.Contains(err.Error(), "nesting") {
		t.Fatal("JSON depth was not bounded before schema decoding")
	}
}

func TestJSONOversizedSingleItemCannotProduceAnEmptySuccessPage(t *testing.T) {
	values := []map[string]string{{"value": strings.Repeat("x", MaxResponseBytes)}}
	if items, err := boundedPage(values); !errors.Is(err, errResponseLimit) || len(items) != 0 {
		t.Fatal("an oversized first item did not return an explicit failure")
	}
	response := httptest.NewRecorder()
	writeJSON(response, http.StatusOK, values[0])
	if response.Code != http.StatusInternalServerError ||
		!strings.Contains(response.Body.String(), `"code":"response_too_large"`) ||
		response.Body.Len() > MaxResponseBytes {
		t.Fatal("oversized response was not replaced by a bounded failure")
	}
}
