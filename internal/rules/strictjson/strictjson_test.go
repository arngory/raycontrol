package strictjson

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAccept(t *testing.T) {
	v, err := Parse([]byte(` {"a":[1,0,9007199254740992,"xé😀\n",true,false,null],"b_2":{}} `[1 : len(` {"a":[1,0,9007199254740992,"xé😀\n",true,false,null],"b_2":{}} `)-1]))
	if err != nil {
		t.Fatal(err)
	}
	a := v.(Object)["a"].([]any)
	if a[2].(uint64) != MaxInt || a[3].(string) != "xé😀\n" || a[6] != nil {
		t.Fatalf("values: %#v", a)
	}
	// JSON's whitespace between tokens and before the value is taken.
	if _, err := Parse([]byte("\n { \"a\" : 1 }")); err != nil {
		t.Fatal(err)
	}
}

// Each of these is what encoding/json takes (or reads differently) and a
// reader must refuse.
func TestRefuse(t *testing.T) {
	for name, s := range map[string]string{
		"uppercase key":     `{"epoch":0,"EPOCH":2}`,
		"duplicate key":     `{"version":1,"version":2}`,
		"exponent":          `{"version":1e3}`,
		"fraction":          `{"version":1.0}`,
		"negative":          `{"version":-1}`,
		"leading zero":      `{"version":01}`,
		"above 2^53":        `{"version":9007199254740993}`,
		"huge":              `{"version":99999999999999999999999}`,
		"trailing newline":  "{\"v\":1}\n",
		"trailing value":    `{"v":1}{}`,
		"bom":               "\xef\xbb\xbf{\"v\":1}",
		"invalid utf-8":     "{\"v\":\"\xff\"}",
		"lone surrogate":    `{"v":"\ud800"}`,
		"key with dash":     `{"x-y":1}`,
		"key from digit":    `{"1a":1}`,
		"empty key":         `{"":1}`,
		"escaped uppercase": `{"EPOCH":1}`,
		"raw control":       "{\"v\":\"a\tb\"}",
		"bad escape":        `{"v":"\x"}`,
		"too deep":          strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1),
		"empty":             ``,
		"trailing comma":    `{"v":1,}`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// encoding/json takes the first ones: the reason for this package.
	var m struct {
		Epoch   uint64
		Version uint64
	}
	if err := json.Unmarshal([]byte(`{"epoch":0,"EPOCH":2}`), &m); err != nil || m.Epoch != 2 {
		t.Fatalf("encoding/json: %v %d", err, m.Epoch)
	}
	if err := json.Unmarshal([]byte(`{"version":1,"version":2}`), &m); err != nil || m.Version != 2 {
		t.Fatalf("encoding/json: %v %d", err, m.Version)
	}
}
