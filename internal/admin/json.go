package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

var jsonField = regexp.MustCompile("^[a-z][a-z0-9_]*$")
var errResponseLimit = errors.New("response exceeds the bounded JSON budget")

// boundedPage reserves 1024 bytes for the wrapper, bounded cursor, and newline.
// The final writer also checks the complete serialized response against the cap.
func boundedPage[T any](values []T) ([]T, error) {
	size := 2
	for index, value := range values {
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		size += len(encoded) + 1
		if size > MaxResponseBytes-1024 {
			if index == 0 {
				return nil, errResponseLimit
			}
			return values[:index], nil
		}
	}
	return values, nil
}

func decodeRequest(w http.ResponseWriter, r *http.Request, target any) (int, error) {
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		return http.StatusUnsupportedMediaType, errors.New("unsupported media type")
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" ||
		(len(params) != 0 && (len(params) != 1 || strings.ToLower(params["charset"]) != "utf-8")) {
		return http.StatusUnsupportedMediaType, errors.New("unsupported media type")
	}
	if r.ContentLength > MaxBodyBytes {
		return http.StatusRequestEntityTooLarge, errors.New("body too large")
	}
	if len(r.Trailer) != 0 {
		return http.StatusBadRequest, errors.New("trailers are not permitted")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var size *http.MaxBytesError
		if errors.As(err, &size) {
			return http.StatusRequestEntityTooLarge, errors.New("body too large")
		}
		return http.StatusBadRequest, errors.New("body unavailable")
	}
	if err := decodeObject(body, target); err != nil {
		return http.StatusBadRequest, err
	}
	return 0, nil
}

func decodeObject(body []byte, target any) error {
	if !utf8.Valid(body) {
		return errors.New("JSON must be valid UTF-8")
	}
	tokens := json.NewDecoder(bytes.NewReader(body))
	tokens.UseNumber()
	token, err := tokens.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("a JSON object is required")
	}
	if err := uniqueJSON(tokens, token, 0); err != nil {
		return err
	}
	if _, err := tokens.Token(); err != io.EOF {
		return errors.New("trailing JSON is not permitted")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("invalid JSON fields")
	}
	return nil
}

func uniqueJSON(decoder *json.Decoder, token json.Token, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting is too deep")
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		keys := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || !jsonField.MatchString(key) || keys[key] {
				return errors.New("duplicate or invalid JSON key")
			}
			keys[key] = true
			value, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON value")
			}
			if err := uniqueJSON(decoder, value, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for decoder.More() {
			value, err := decoder.Token()
			if err != nil {
				return errors.New("invalid JSON value")
			}
			if err := uniqueJSON(decoder, value, depth+1); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte("{\"error\":{\"code\":\"internal_error\",\"message\":\"The operation could not be completed.\"}}")
	} else if len(body)+1 > MaxResponseBytes {
		status = http.StatusInternalServerError
		body = []byte("{\"error\":{\"code\":\"response_too_large\",\"message\":\"The response exceeds the supported size.\"}}")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}
