package output

import "testing"

func TestCSVText(t *testing.T) {
	for _, value := range []string{"=1+1", " +1", "\t-2", "\uFEFF@name"} {
		if got := csvText(value); got != "'"+value {
			t.Errorf("csvText(%q) = %q", value, got)
		}
	}
	for _, value := range []string{"", "200", "标题,详情", "a=b", "a+b@example.org"} {
		if got := csvText(value); got != value {
			t.Errorf("csvText(%q) = %q", value, got)
		}
	}
}
