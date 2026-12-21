package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"strings"
)

// DecodeRequest checks the JSON media type and decodes a complete request DTO.
func DecodeRequest(w http.ResponseWriter, r *http.Request, dst any) bool {
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		media, _, err := mime.ParseMediaType(contentType)
		json := media == "application/json" || strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json")
		if err != nil || !json {
			WriteProblem(w, r, http.StatusUnsupportedMediaType, "", "")
			return false
		}
	} else if r.ContentLength != 0 {
		WriteProblem(w, r, http.StatusUnsupportedMediaType, "", "")
		return false
	}
	return DecodeJSON(w, r, dst)
}

// DecodeJSON reads a complete JSON object into a request DTO. Unknown fields
// are ignored; explicit DTO field names are matched case-sensitively.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	body, err := io.ReadAll(r.Body)
	if err == nil {
		err = decodeObject(body, dst)
	}
	if err == nil {
		return true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		WriteProblem(w, r, http.StatusRequestEntityTooLarge, "", fmt.Sprintf("Request body is larger than %d bytes", tooLarge.Limit))
	} else {
		WriteProblem(w, r, http.StatusBadRequest, "", "Unreadable request body")
	}
	return false
}

func decodeObject(body []byte, dst any) error {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return errors.New("expected JSON object")
	}
	// encoding/json v1 folds field names. Filter keys for explicit, flat
	// request structs so unintended casing is treated as an unknown field.
	typ := reflect.TypeOf(dst)
	if typ != nil && typ.Kind() == reflect.Pointer && typ.Elem().Kind() == reflect.Struct {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return err
		}
		typ = typ.Elem()
		exact := make(map[string]json.RawMessage, typ.NumField())
		for _, field := range reflect.VisibleFields(typ) {
			if !field.IsExported() || field.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" {
				name = field.Name
			}
			if value, ok := fields[name]; ok {
				exact[name] = value
			}
		}
		var err error
		body, err = json.Marshal(exact)
		if err != nil {
			return err
		}
	}
	return json.Unmarshal(body, dst)
}
