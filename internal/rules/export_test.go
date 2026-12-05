package rules

// NewKeySetForTest lets the tests outside the package (e2e_test.go) take
// the vector's TEST key: it is compiled into no binary.
var NewKeySetForTest = newKeySet
