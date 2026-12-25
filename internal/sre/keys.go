package sre

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// CheckKeys refuses a declarations document whose keys are not spelled
// exactly as declared. encoding/json matches keys without regard to case,
// so "Window" would otherwise fill window, and with both present the
// later one would silently win.
func CheckKeys(raw []byte) error {
	return CheckKeysAs(raw, Declarations{})
}

// CheckKeysAs is CheckKeys for a document decoded into a value of like's
// type, such as the rightsize section of --config: every struct key must
// match its json tag exactly; map keys are free.
func CheckKeysAs(raw []byte, like any) error {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return err
	}
	return exactKeys(v, reflect.TypeOf(like), "")
}

func exactKeys(v any, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name != "" && name != "-" {
				fields[name] = f.Type
			}
		}
		for k, sub := range m {
			ft, ok := fields[k]
			if !ok {
				return fmt.Errorf("unknown field %s (keys are case-sensitive)", strconv.Quote(path+k))
			}
			if err := exactKeys(sub, ft, path+k+"."); err != nil {
				return err
			}
		}
	case reflect.Slice:
		if l, ok := v.([]any); ok {
			for i, sub := range l {
				if err := exactKeys(sub, t.Elem(), fmt.Sprintf("%s%d.", path, i)); err != nil {
					return err
				}
			}
		}
	case reflect.Map:
		if m, ok := v.(map[string]any); ok {
			for k, sub := range m {
				if err := exactKeys(sub, t.Elem(), path+k+"."); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
