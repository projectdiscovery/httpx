package runner

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestFilterOperatorParse(t *testing.T) {
	f := FilterOperator{flag: "-mrt, -match-response-time"}

	t.Run("valid", func(t *testing.T) {
		for _, tc := range []struct {
			in       string
			operator string
			value    time.Duration
		}{
			{in: "<1s", operator: "<", value: time.Second},
			{in: ">1s", operator: ">", value: time.Second},
			{in: "=1s", operator: "=", value: time.Second},
			{in: "<=1s", operator: "<=", value: time.Second},
			{in: ">=1s", operator: ">=", value: time.Second},
			{in: "!=1s", operator: "!=", value: time.Second},
			{in: "<100ms", operator: "<", value: 100 * time.Millisecond},
			// A bare number is read as seconds.
			{in: ">=5", operator: ">=", value: 5 * time.Second},
			{in: ">+.5", operator: ">", value: 500 * time.Millisecond},
			{in: ">-0.5", operator: ">", value: -500 * time.Millisecond},
			// Surrounding spaces are trimmed.
			{in: ">= 5s ", operator: ">=", value: 5 * time.Second},
			{in: " >= 5s ", operator: ">=", value: 5 * time.Second},
			{in: ">=-1s", operator: ">=", value: -time.Second},
			{in: ">=1m30s", operator: ">=", value: 90 * time.Second},
		} {
			t.Run(tc.in, func(t *testing.T) {
				operator, value, err := f.Parse(tc.in)
				require.NoError(t, err)
				require.Equal(t, tc.operator, operator)
				require.Equal(t, tc.value, value)
			})
		}
	})

	t.Run("rejected", func(t *testing.T) {
		for _, in := range []string{
			// No operator at all.
			"1s",
			"",
			// An unknown prefix must not silently bypass the operator switch.
			"abc>1s",
			"==1s",
			// Chained comparisons are not a supported expression.
			"<1s>2s",
			">1s<2s",
			// Repeated operators must not discard the rest of the expression.
			">1s>2s",
			"<=1s<=2s",
			"!=1s!=2s",
			">1s>",
			// A trailing number must not gain a unit from the bare-seconds fallback.
			">1s2",
			">1m30",
			"<-1s2",
			// An operator with nothing after it.
			">=",
			// Not a number and not a duration.
			">=abc",
			// A bare number too large to hold as a duration once seconds are
			// added. This used to come back as 0 with no error, which turned
			// -mrt into a filter that matched every host.
			">=10000000000",
			">=99999999999999999999",
		} {
			t.Run(in, func(t *testing.T) {
				_, value, err := f.Parse(in)
				require.Error(t, err, "expected %q to be rejected", in)
				require.Zero(t, value)
			})
		}
	})
}

func TestMatchResponseTime(t *testing.T) {
	target := time.Second
	for _, tc := range []struct {
		op     string
		actual time.Duration
		want   bool
	}{
		{op: ">", actual: target - time.Millisecond, want: false},
		{op: ">", actual: target, want: false},
		{op: ">", actual: target + time.Millisecond, want: true},
		{op: ">=", actual: target - time.Millisecond, want: false},
		{op: ">=", actual: target, want: true},
		{op: ">=", actual: target + time.Millisecond, want: true},
		{op: "<", actual: target - time.Millisecond, want: true},
		{op: "<", actual: target, want: false},
		{op: "<", actual: target + time.Millisecond, want: false},
		{op: "<=", actual: target - time.Millisecond, want: true},
		{op: "<=", actual: target, want: true},
		{op: "<=", actual: target + time.Millisecond, want: false},
		{op: "=", actual: target - time.Millisecond, want: false},
		{op: "=", actual: target, want: true},
		{op: "=", actual: target + time.Millisecond, want: false},
		{op: "!=", actual: target - time.Millisecond, want: true},
		{op: "!=", actual: target, want: false},
		{op: "!=", actual: target + time.Millisecond, want: true},
	} {
		require.Equal(t, tc.want, matchResponseTime(tc.op, tc.actual, target), "%s with %s vs %s", tc.op, tc.actual, target)
	}
}
