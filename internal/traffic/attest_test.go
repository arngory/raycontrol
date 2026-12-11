package traffic

import "testing"

// rayd naive's app-attest-v1 counters and mode come with its line; a field
// that is not sane is dropped, the bytes kept.
func TestParseLineAttest(t *testing.T) {
	r, err := parseLine([]byte(`{"v":1,"boot":"b","users":{},"attest":{"connections":{"attested":3,"unattested":-1,"failed":0},` +
		`"tagged":{"ru-banks":{"pass":2,"refused":1},"own:mine":{"refused":4},"(unknown)":{"pass":1}},"lists_mismatch":5,"mode":"strict","problem":"no file of the node's settings; the mode is off here"}}`))
	if err != nil || r.Attest == nil {
		t.Fatal(r, err)
	}
	a := r.Attest
	if a.Mode != "strict" || a.Connections["attested"] != 3 || a.Connections["unattested"] != 0 || a.Tagged["ru-banks"]["refused"] != 1 ||
		a.Tagged["own:mine"]["refused"] != 4 || a.Tagged["(unknown)"]["pass"] != 1 || a.ListsMismatch != 5 || a.Problem != "no file of the node's settings; the mode is off here" {
		t.Fatalf("%+v", a)
	}
	for _, bad := range []string{
		`{"connections":{"other":1}}`,
		`{"tagged":{"Bad Tag":{"pass":1}}}`,
		`{"tagged":{"a":{"dropped":1}}}`,
		`{"mode":"loose"}`,
		`{"problem":"a\nb"}`,
		`[1]`,
	} {
		r, err := parseLine([]byte(`{"v":1,"boot":"b","users":{"u5":{"up":1,"down":2}},"attest":` + bad + `}`))
		if err != nil || r.Attest != nil || r.Users["u5"].Up != 1 {
			t.Errorf("%s: %+v %v", bad, r.Attest, err)
		}
	}
	if r, _ := parseLine([]byte(`{"v":1,"boot":"b","users":{}}`)); r.Attest != nil {
		t.Fatal("no field, and counters")
	}
}
