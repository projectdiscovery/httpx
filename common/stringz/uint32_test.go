package stringz

import "testing"

// A value above the uint32 range must be rejected, not wrapped around.
func TestStringToSliceUInt32RejectsOverflow(t *testing.T) {
	got, err := StringToSliceUInt32("1,4294967296")
	if err == nil {
		t.Fatalf("expected an error, got %v", got)
	}
	got, err = StringToSliceUInt32("0,4294967295")
	if err != nil || len(got) != 2 || got[1] != 4294967295 {
		t.Fatalf("got %v, %v", got, err)
	}
}
