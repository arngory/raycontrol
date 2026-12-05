package rules

import (
	"fmt"

	"github.com/arngory/raycontrol/internal/rules/strictjson"
)

// Readers of a parsed object (§3, strict reading): a known key holds its
// type, never null; required says whether it may be missing. Unknown keys
// are not looked at.
type object strictjson.Object

func asObject(v any) (object, bool) {
	o, ok := v.(strictjson.Object)
	return object(o), ok
}

func (o object) uint(k string, required bool) (uint64, bool, error) {
	v, ok := o[k]
	if !ok {
		if required {
			return 0, false, fmt.Errorf("%q missing", k)
		}
		return 0, false, nil
	}
	n, ok := v.(uint64)
	if !ok {
		return 0, false, fmt.Errorf("%q is not an integer", k)
	}
	return n, true, nil
}

func (o object) str(k string, required bool) (string, bool, error) {
	v, ok := o[k]
	if !ok {
		if required {
			return "", false, fmt.Errorf("%q missing", k)
		}
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("%q is not a string", k)
	}
	return s, true, nil
}

func (o object) arr(k string) ([]any, error) {
	v, ok := o[k]
	if !ok {
		return nil, fmt.Errorf("%q missing", k)
	}
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%q is not an array", k)
	}
	return a, nil
}

func (o object) obj(k string) (object, error) {
	v, ok := o[k]
	if !ok {
		return nil, fmt.Errorf("%q missing", k)
	}
	x, ok := asObject(v)
	if !ok {
		return nil, fmt.Errorf("%q is not an object", k)
	}
	return x, nil
}
